
from pathlib import Path, PurePosixPath
from zipfile import ZipFile, BadZipFile
import shutil
import stat
import uuid


BASE_WORKSPACE = (
    Path(__file__).resolve().parent
    / "workspace"
    / "uploaded_projects"
)

# Configurable safety limits. Adjust after measuring real project ZIPs.
MAX_ARCHIVE_BYTES = 250 * 1024 * 1024       # 250 MB compressed ZIP
MAX_MEMBERS = 25_000                        # Files and directory entries
MAX_MEMBER_BYTES = 250 * 1024 * 1024        # 250 MB per extracted file
MAX_TOTAL_EXTRACTED_BYTES = 1024 * 1024**2   # 1 GB total
MAX_COMPRESSION_RATIO = 1000                # Uncompressed / compressed


def _safe_member_parts(member_name):
    """Validate ZIP paths consistently across operating systems."""
    if not member_name or "\x00" in member_name:
        raise ValueError("ZIP contains an invalid member path.")

    # ZIP paths should use forward slashes. Reject ambiguous paths.
    if "\\" in member_name:
        raise ValueError(
            "ZIP contains a path with unsupported backslashes."
        )

    path = PurePosixPath(member_name)

    if path.is_absolute() or ".." in path.parts:
        raise ValueError(
            f"Unsafe ZIP path detected: {member_name}"
        )

    # Reject Windows drive-like paths, even when running on Linux.
    if path.parts and ":" in path.parts[0]:
        raise ValueError(
            f"Unsafe ZIP path detected: {member_name}"
        )

    return path.parts


def create_project_workspace():
    BASE_WORKSPACE.mkdir(parents=True, exist_ok=True)

    project_id = uuid.uuid4().hex[:12]
    project_path = BASE_WORKSPACE / project_id
    project_path.mkdir(parents=True, exist_ok=False)

    return project_id, project_path


def extract_project_zip(zip_path):
    """
    Extract a ZIP into an isolated workspace with resource limits.

    Returns:
        {
            "project_id": "...",
            "project_path": "...",
            "file_count": ...
        }
    """
    zip_path = Path(zip_path).resolve()

    if not zip_path.exists() or not zip_path.is_file():
        raise ValueError("Uploaded project is not a valid file.")

    if zip_path.suffix.lower() != ".zip":
        raise ValueError("Only .zip project files are supported.")

    if zip_path.stat().st_size > MAX_ARCHIVE_BYTES:
        raise ValueError(
            f"ZIP exceeds the {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB "
            "compressed upload limit."
        )

    project_id, project_path = create_project_workspace()

    try:
        with ZipFile(zip_path, "r") as archive:
            members = archive.infolist()

            if not members:
                raise ValueError("The uploaded ZIP is empty.")

            if len(members) > MAX_MEMBERS:
                raise ValueError(
                    f"ZIP contains too many entries; maximum is "
                    f"{MAX_MEMBERS}."
                )

            validated = []
            seen_paths = set()

            for member in members:
                parts = _safe_member_parts(member.filename)
                normalized = "/".join(parts)

                if normalized in seen_paths:
                    raise ValueError(
                        f"Duplicate ZIP path detected: {member.filename}"
                    )
                seen_paths.add(normalized)

                # Reject symbolic links and other non-regular special files.
                unix_mode = member.external_attr >> 16
                file_type = stat.S_IFMT(unix_mode)

                if file_type == stat.S_IFLNK:
                    raise ValueError(
                        f"Symbolic links are not allowed: {member.filename}"
                    )

                if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ValueError(
                        f"Unsupported special file: {member.filename}"
                    )

                if member.file_size < 0 or member.compress_size < 0:
                    raise ValueError("ZIP contains invalid size metadata.")

                if member.is_dir():
                    validated.append((member, parts, True))
                    continue

                if member.file_size > MAX_MEMBER_BYTES:
                    raise ValueError(
                        f"File exceeds extraction limit: {member.filename}"
                    )

                if member.file_size:
                    if member.compress_size == 0:
                        raise ValueError(
                            f"Invalid compression metadata: {member.filename}"
                        )

                    ratio = member.file_size / member.compress_size
                    if ratio > MAX_COMPRESSION_RATIO:
                        raise ValueError(
                            f"Suspicious compression ratio: {member.filename}"
                        )

                validated.append((member, parts, False))

            extracted_files = 0
            total_extracted = 0
            root = project_path.resolve()

            for member, parts, is_directory in validated:
                target_path = root.joinpath(*parts).resolve()

                try:
                    target_path.relative_to(root)
                except ValueError:
                    raise ValueError(
                        "ZIP extraction attempted to escape "
                        "the project workspace."
                    )

                if is_directory:
                    target_path.mkdir(parents=True, exist_ok=True)
                    continue

                target_path.parent.mkdir(parents=True, exist_ok=True)

                member_bytes = 0

                with archive.open(member, "r") as source:
                    # Exclusive creation prevents overwriting existing files.
                    with open(target_path, "xb") as destination:
                        while True:
                            chunk = source.read(1024 * 1024)
                            if not chunk:
                                break

                            member_bytes += len(chunk)
                            total_extracted += len(chunk)

                            if member_bytes > MAX_MEMBER_BYTES:
                                raise ValueError(
                                    f"File exceeded extraction limit: "
                                    f"{member.filename}"
                                )

                            if total_extracted > MAX_TOTAL_EXTRACTED_BYTES:
                                raise ValueError(
                                    "ZIP exceeds the total extracted-size limit."
                                )

                            destination.write(chunk)

                if member_bytes != member.file_size:
                    raise ValueError(
                        f"Extracted size mismatch: {member.filename}"
                    )

                extracted_files += 1

    except BadZipFile as exc:
        shutil.rmtree(project_path, ignore_errors=True)
        raise ValueError("The uploaded file is not a valid ZIP.") from exc

    except Exception:
        shutil.rmtree(project_path, ignore_errors=True)
        raise

    return {
        "project_id": project_id,
        "project_path": str(project_path),
        "file_count": extracted_files,
    }
