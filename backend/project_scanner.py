from pathlib import Path


SUPPORTED_EXTENSIONS = {
    ".py",
    ".md",
    ".txt",
    ".json",
    ".yaml",
    ".yml"
}


IGNORED_DIRECTORIES = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "env"
}


def scan_project(project_path: str) -> dict:

    root = Path(project_path)

    if not root.exists():
        raise FileNotFoundError(
            f"Project path does not exist: {project_path}"
        )

    if not root.is_dir():
        raise ValueError(
            "Project path must be a directory."
        )

    files = []
    python_files = []
    config_files = []
    documentation_files = []

    for path in root.rglob("*"):

        if not path.is_file():
            continue

        if any(
            ignored in path.parts
            for ignored in IGNORED_DIRECTORIES
        ):
            continue

        extension = path.suffix.lower()

        if extension not in SUPPORTED_EXTENSIONS:
            continue

        relative_path = path.relative_to(root)

        file_info = {
            "path": str(relative_path),
            "extension": extension,
            "size_bytes": path.stat().st_size
        }

        files.append(file_info)

        if extension == ".py":
            python_files.append(str(relative_path))

        elif extension in {".json", ".yaml", ".yml"}:
            config_files.append(str(relative_path))

        elif extension in {".md", ".txt"}:
            documentation_files.append(
                str(relative_path)
            )

    return {
        "project_name": root.name,
        "total_files": len(files),
        "python_files": python_files,
        "config_files": config_files,
        "documentation_files": documentation_files,
        "files": files
    }


def read_project_files(
    project_path: str,
    max_file_size: int = 100_000
) -> list[dict]:

    root = Path(project_path)

    results = []

    for path in root.rglob("*"):

        if not path.is_file():
            continue

        if any(
            ignored in path.parts
            for ignored in IGNORED_DIRECTORIES
        ):
            continue

        if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue

        if path.stat().st_size > max_file_size:
            continue

        try:
            content = path.read_text(
                encoding="utf-8"
            )
        except UnicodeDecodeError:
            continue

        results.append(
            {
                "path": str(
                    path.relative_to(root)
                ),
                "content": content
            }
        )

    return results