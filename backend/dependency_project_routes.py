"""Workspace-scoped project snapshot discovery and Dependency Intelligence analysis."""
from __future__ import annotations

import io
import os
import re
import stat
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from auth_routes import current_user
from dependency_intelligence import analyze_archive, MAX_ARCHIVE_BYTES
from dependency_store import save_report


router = APIRouter(tags=["Dependency Intelligence"])


def _workspace(user: dict) -> str:
    workspace_id = str(user.get("workspace_id") or "").strip()
    if not workspace_id:
        raise HTTPException(
            status_code=403,
            detail="Your account has no active workspace.",
        )
    return workspace_id


def _github_metadata(assessment_id: str) -> dict | None:
    try:
        from github_integration.storage import get_assessment_source
        row = get_assessment_source(assessment_id)
    except Exception:
        return None

    if not row:
        return None

    owner = str(row.get("owner") or "").strip()
    repo = str(row.get("repo") or "").strip()
    branch = str(row.get("branch") or "").strip()
    commit_sha = str(row.get("commit_sha") or "").strip()

    if not (owner and repo and branch and commit_sha):
        return None

    return {
        "type": "github",
        "repository": f"{owner}/{repo}",
        "repository_url": row.get("repo_url"),
        "branch": branch,
        "commit_sha": commit_sha,
        "pinned_revision": True,
    }


# Only files consumed by the static dependency analyzer are copied into memory.
DI_SOURCE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".mjs", ".cjs",
    ".ts", ".tsx", ".mts", ".cts", ".java",
}
DI_MANIFEST_NAMES = {"package.json", "package-lock.json", "pom.xml"}
DI_EXCLUDED_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".next", ".nuxt", "dist", "build", "coverage", "target",
    ".idea", ".vscode", ".ssh", ".aws", ".azure", ".gcloud", ".kube",
    ".terraform", ".secrets", "secrets", "credentials",
}
DI_EXCLUDED_NAMES = {
    ".npmrc", ".pypirc", "credentials", "credentials.json", "secrets.json",
    "id_rsa", "id_ed25519", "known_hosts",
}
DI_MAX_FILES = 4500
DI_MAX_FILE_BYTES = 1_000_000
DI_MAX_TOTAL_BYTES = 20 * 1024 * 1024


class ProjectAnalysisRequest(BaseModel):
    assessment_id: str = Field(min_length=1, max_length=128)


def _safe_project_root(raw_path: str | Path) -> Path:
    """Ensure a stored source path resolves inside ARENA's uploaded-project root."""
    from project_ingestion import BASE_WORKSPACE

    candidate = Path(raw_path)
    if candidate.is_symlink():
        raise HTTPException(
            status_code=403,
            detail="The selected project source is not a trusted directory.",
        )

    base = BASE_WORKSPACE.resolve()
    root = candidate.resolve()

    try:
        root.relative_to(base)
    except ValueError as exc:
        raise HTTPException(
            status_code=403,
            detail="The selected project source is outside the authorized project workspace.",
        ) from exc

    if root == base or not root.is_dir():
        raise HTTPException(
            status_code=404,
            detail="The stored project source is no longer available.",
        )

    return root


def _source_for_assessment(
    assessment_id: str,
    workspace_id: str,
) -> dict:
    """Resolve a saved project snapshot only through workspace-owned assessment rows."""
    from assessment_store import get_assessment_for_workspace
    from project_ingestion import BASE_WORKSPACE

    detail = get_assessment_for_workspace(assessment_id, workspace_id)

    if detail:
        assessment = detail.get("assessment") or {}

        if str(assessment.get("status") or "").upper() != "COMPLETED":
            raise HTTPException(
                status_code=409,
                detail=(
                    "Wait for this project examination to finish "
                    "before running Dependency Intelligence."
                ),
            )

        project_id = str((detail.get("project") or {}).get("project_id") or "")

        if not re.fullmatch(r"[a-fA-F0-9]{8,32}", project_id):
            raise HTTPException(
                status_code=409,
                detail="This assessment does not have a valid stored project snapshot.",
            )

        root = _safe_project_root(BASE_WORKSPACE / project_id)
        github = _github_metadata(assessment_id)

        return {
            "root": root,
            "filename": str(
                (detail.get("project") or {}).get("filename") or "Project"
            ),
            "assessment_id": assessment_id,
            "project_id": project_id,
            "source": github or {"type": "zip"},
        }

    # Production Readiness records live in their own database.
    import main as arena_main

    con = arena_main._readiness_db()
    try:
        row = con.execute(
            """
            SELECT assessment_id, status, filename, project_path,
                   project_id, workspace_id
            FROM production_readiness_jobs
            WHERE assessment_id=? AND workspace_id=?
            """,
            (assessment_id, workspace_id),
        ).fetchone()
    finally:
        con.close()

    if not row:
        raise HTTPException(
            status_code=404,
            detail="No project examination with that ID was found in your workspace.",
        )

    if str(row["status"] or "").upper() != "COMPLETED":
        raise HTTPException(
            status_code=409,
            detail=(
                "Wait for this project examination to finish "
                "before running Dependency Intelligence."
            ),
        )

    root = _safe_project_root(str(row["project_path"] or ""))
    github = _github_metadata(assessment_id)

    return {
        "root": root,
        "filename": str(row["filename"] or "Project"),
        "assessment_id": assessment_id,
        "project_id": str(row["project_id"] or ""),
        "source": github or {"type": "zip"},
    }


def _build_dependency_archive(project_root: Path) -> bytes:
    """Build a bounded in-memory archive; never execute or persist repository code."""
    output = io.BytesIO()
    total_bytes = 0
    file_count = 0

    try:
        with zipfile.ZipFile(
            output,
            "w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=6,
        ) as archive:
            for current, dirs, files in os.walk(
                project_root,
                topdown=True,
                followlinks=False,
            ):
                current_path = Path(current)
                dirs[:] = [
                    name
                    for name in dirs
                    if name not in DI_EXCLUDED_DIRS
                    and not (current_path / name).is_symlink()
                ]

                for name in files:
                    path = current_path / name
                    lower = name.lower()

                    if path.is_symlink() or lower in DI_EXCLUDED_NAMES:
                        continue

                    if lower.startswith(".env") or lower.endswith((
                        ".env", ".secret", ".secrets", ".pem", ".key",
                        ".p12", ".pfx", ".crt", ".cer", ".keystore",
                        ".secret.py", ".secrets.py",
                    )):
                        continue

                    is_manifest = (
                        lower in DI_MANIFEST_NAMES
                        or bool(
                            re.fullmatch(
                                r"requirements(?:[-_.][a-z0-9_-]+)?\.txt",
                                lower,
                            )
                        )
                    )

                    if not is_manifest and path.suffix.lower() not in DI_SOURCE_EXTENSIONS:
                        continue

                    try:
                        info = path.stat(follow_symlinks=False)
                    except OSError:
                        continue

                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_size <= 0
                        or info.st_size > DI_MAX_FILE_BYTES
                    ):
                        continue

                    file_count += 1
                    total_bytes += info.st_size

                    if (
                        file_count > DI_MAX_FILES
                        or total_bytes > DI_MAX_TOTAL_BYTES
                    ):
                        raise HTTPException(
                            status_code=413,
                            detail=(
                                "This project contains too many or too-large "
                                "dependency/source files for one analysis. "
                                "Narrow the project snapshot and retry."
                            ),
                        )

                    try:
                        with path.open("rb") as stream:
                            data = stream.read(DI_MAX_FILE_BYTES + 1)
                    except OSError:
                        continue

                    if len(data) != info.st_size or len(data) > DI_MAX_FILE_BYTES:
                        continue

                    archive.writestr(
                        path.relative_to(project_root).as_posix(),
                        data,
                    )

    except HTTPException:
        raise
    except (OSError, zipfile.BadZipFile) as exc:
        raise HTTPException(
            status_code=422,
            detail=(
                "The stored project source could not be read safely. "
                "Reconnect or upload a fresh snapshot."
            ),
        ) from exc

    payload = output.getvalue()

    if file_count == 0:
        raise HTTPException(
            status_code=422,
            detail=(
                "No supported dependency manifests or source files "
                "were found in this project snapshot."
            ),
        )

    if len(payload) > MAX_ARCHIVE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=(
                "The selected project's supported source files exceed "
                "the Dependency Intelligence archive limit."
            ),
        )

    return payload


def _persist_project_report(
    report: dict,
    filename: str,
    workspace_id: str,
) -> dict:
    """Persist a project-snapshot report in MongoDB."""
    report["analysis_id"] = __import__("uuid").uuid4().__str__()
    report["created_at"] = datetime.now(timezone.utc).isoformat()
    report["filename"] = filename

    try:
        return save_report(report, filename, workspace_id)
    except ValueError as exc:
        if str(exc) == "STORAGE_LIMIT_EXCEEDED":
            raise HTTPException(
                status_code=413,
                detail=(
                    "Free plan storage limit exceeded. "
                    "Upgrade your plan or remove stored project data."
                ),
            ) from exc
        print(
            "Dependency Intelligence project report persistence failed: "
            f"{type(exc).__name__}: {exc}"
        )
        raise HTTPException(
            status_code=500,
            detail="Dependency analysis could not be saved.",
        ) from exc
    except Exception as exc:
        print(
            "Dependency Intelligence project report persistence failed: "
            f"{type(exc).__name__}: {exc}"
        )
        raise HTTPException(
            status_code=500,
            detail="Dependency analysis could not be saved.",
        ) from exc


@router.get("/projects")
def list_analyzable_projects(
    limit: int = Query(default=50, ge=1, le=100),
    user: dict = Depends(current_user),
):
    """List completed project snapshots owned by the authenticated workspace."""
    workspace_id = _workspace(user)
    from assessment_store import list_assessments_for_workspace
    import main as arena_main

    projects = []

    for item in list_assessments_for_workspace(workspace_id, limit=limit):
        if str(item.get("status") or "").upper() != "COMPLETED":
            continue

        project_id = str(item.get("project_id") or "")

        try:
            from project_ingestion import BASE_WORKSPACE
            _safe_project_root(BASE_WORKSPACE / project_id)
            source_available = True
        except (HTTPException, ValueError, OSError):
            source_available = False

        assessment_id = str(item.get("assessment_id") or "")

        projects.append({
            "assessment_id": assessment_id,
            "project_id": project_id,
            "filename": item.get("filename") or "Project",
            "created_at": item.get("completed_at") or item.get("created_at"),
            "source": _github_metadata(assessment_id) or {"type": "zip"},
            "source_available": source_available,
            "examination": "Security Command",
            "status": "COMPLETED",
        })

    con = arena_main._readiness_db()
    try:
        rows = con.execute(
            """
            SELECT assessment_id, filename, project_path, project_id,
                   created_at, updated_at, status
            FROM production_readiness_jobs
            WHERE workspace_id=?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (workspace_id, limit),
        ).fetchall()
    finally:
        con.close()

    for row in rows:
        if str(row["status"] or "").upper() != "COMPLETED":
            continue

        try:
            _safe_project_root(str(row["project_path"] or ""))
            source_available = True
        except (HTTPException, ValueError, OSError):
            source_available = False

        assessment_id = str(row["assessment_id"] or "")

        projects.append({
            "assessment_id": assessment_id,
            "project_id": str(row["project_id"] or ""),
            "filename": str(row["filename"] or "Project"),
            "created_at": row["updated_at"] or row["created_at"],
            "source": _github_metadata(assessment_id) or {"type": "zip"},
            "source_available": source_available,
            "examination": "Production Readiness",
            "status": "COMPLETED",
        })

    projects.sort(
        key=lambda item: str(item.get("created_at") or ""),
        reverse=True,
    )
    return {"projects": projects[:limit]}


@router.post("/analyze-project", status_code=201)
def analyze_existing_project(
    body: ProjectAnalysisRequest,
    enrich_osv: bool = Query(default=True),
    user: dict = Depends(current_user),
):
    workspace_id = _workspace(user)
    resolved = _source_for_assessment(
        body.assessment_id.strip(),
        workspace_id,
    )
    archive = _build_dependency_archive(resolved["root"])

    try:
        report = analyze_archive(
            archive,
            resolved["filename"],
            enrich_osv=enrich_osv,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        print(
            "Dependency Intelligence project analysis failed: "
            f"{type(exc).__name__}: {exc}"
        )
        raise HTTPException(
            status_code=500,
            detail=(
                "Dependency analysis could not be completed "
                "for this project snapshot."
            ),
        ) from exc

    report["arena_project_link"] = {
        "assessment_id": resolved["assessment_id"],
        "project_id": resolved["project_id"],
        "filename": resolved["filename"],
        "source_metadata": resolved["source"],
        "link_method": "PROJECT_SNAPSHOT",
        "linked_at": datetime.now(timezone.utc).isoformat(),
    }

    return _persist_project_report(
        report,
        resolved["filename"],
        workspace_id,
    )