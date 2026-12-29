"""Authenticated, workspace-scoped Dependency Intelligence API."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel

from auth_routes import current_user
from dependency_intelligence import analyze_archive, MAX_ARCHIVE_BYTES
from dependency_store import (
    delete_report,
    get_report,
    list_reports,
    save_report,
    update_report,
)
from workspace_usage import remove_asset


router = APIRouter(
    prefix="/arena/dependency-intelligence",
    tags=["Dependency Intelligence"],
)


def _workspace(user: dict) -> str:
    value = str(user.get("workspace_id") or "").strip()
    if not value:
        raise HTTPException(
            status_code=403,
            detail="Your account has no active workspace.",
        )
    return value


class ProjectLinkRequest(BaseModel):
    assessment_id: str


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


def _resolve_completed_assessment_link(
    assessment_id: str,
    workspace_id: str,
) -> dict:
    """Resolve a workspace-owned completed assessment to a stable project identity."""
    from assessment_store import get_assessment_for_workspace

    detail = get_assessment_for_workspace(assessment_id, workspace_id)
    project_id = ""
    filename = "Project"

    if detail:
        status = str(
            (detail.get("assessment") or {}).get("status") or ""
        ).upper()

        if status != "COMPLETED":
            raise HTTPException(
                status_code=409,
                detail="Link only to a completed assessment.",
            )

        project = detail.get("project") or {}
        project_id = str(project.get("project_id") or "").strip()
        filename = str(project.get("filename") or filename)

    else:
        # Production Readiness assessments live in the main application database.
        import main as arena_main

        con = arena_main._readiness_db()
        try:
            row = con.execute(
                """
                SELECT assessment_id, status, filename, project_id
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
                detail="Completed assessment was not found in this workspace.",
            )

        if str(row["status"] or "").upper() != "COMPLETED":
            raise HTTPException(
                status_code=409,
                detail="Link only to a completed assessment.",
            )

        project_id = str(row["project_id"] or "").strip()
        filename = str(row["filename"] or filename)

    github = _github_metadata(assessment_id)

    if github:
        identity_key = "github:" + "|".join([
            github["repository"].casefold(),
            github["branch"].casefold(),
            github["commit_sha"].casefold(),
        ])
    elif project_id:
        identity_key = f"project:{project_id}"
    else:
        raise HTTPException(
            status_code=409,
            detail="This assessment has no reliable project identity and cannot be linked.",
        )

    return {
        "assessment_id": assessment_id,
        "project_id": project_id,
        "filename": filename,
        "identity_key": identity_key,
        "source_metadata": github,
        "link_method": "USER_CONFIRMED",
        "linked_at": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/analyze", status_code=201)
async def analyze_dependency_archive(
    file: UploadFile = File(...),
    enrich_osv: bool = Query(default=True),
    user: dict = Depends(current_user),
):
    workspace_id = _workspace(user)
    filename = Path(file.filename or "project.zip").name

    if not filename.lower().endswith(".zip"):
        await file.close()
        raise HTTPException(
            status_code=400,
            detail="Only ZIP dependency-analysis archives are supported.",
        )

    try:
        content = await file.read(MAX_ARCHIVE_BYTES + 1)
    finally:
        await file.close()

    if len(content) > MAX_ARCHIVE_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Upload exceeds the 25 MB compressed archive limit.",
        )

    try:
        report = analyze_archive(
            content,
            filename,
            enrich_osv=enrich_osv,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        print(
            "Dependency Intelligence analysis failed: "
            f"{type(exc).__name__}: {exc}"
        )
        raise HTTPException(
            status_code=500,
            detail="Dependency analysis could not be completed.",
        ) from exc

    report["analysis_id"] = str(uuid.uuid4())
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
            "Dependency Intelligence persistence failed: "
            f"{type(exc).__name__}: {exc}"
        )
        raise HTTPException(
            status_code=500,
            detail="Dependency analysis could not be saved.",
        ) from exc
    except Exception as exc:
        print(
            "Dependency Intelligence persistence failed: "
            f"{type(exc).__name__}: {exc}"
        )
        raise HTTPException(
            status_code=500,
            detail="Dependency analysis could not be saved.",
        ) from exc


@router.get("/analyses")
def list_dependency_analyses(
    limit: int = Query(default=25, ge=1, le=100),
    user: dict = Depends(current_user),
):
    workspace_id = _workspace(user)

    try:
        return {"analyses": list_reports(workspace_id, limit)}
    except Exception as exc:
        print(
            "Dependency Intelligence listing failed: "
            f"{type(exc).__name__}: {exc}"
        )
        raise HTTPException(
            status_code=500,
            detail="Dependency analyses could not be loaded.",
        ) from exc


@router.post("/analyses/{analysis_id}/link")
def link_dependency_analysis(
    analysis_id: str,
    body: ProjectLinkRequest,
    user: dict = Depends(current_user),
):
    """Explicitly associate a dependency report with a completed project assessment."""
    workspace_id = _workspace(user)
    link = _resolve_completed_assessment_link(
        body.assessment_id.strip(),
        workspace_id,
    )

    try:
        report = get_report(workspace_id, analysis_id)
        if not report:
            raise HTTPException(
                status_code=404,
                detail="Dependency analysis was not found in this workspace.",
            )

        report["arena_project_link"] = link

        if not update_report(workspace_id, analysis_id, report):
            raise HTTPException(
                status_code=404,
                detail="Dependency analysis was not found in this workspace.",
            )

        return {
            "linked": True,
            "analysis_id": analysis_id,
            "arena_project_link": link,
        }

    except HTTPException:
        raise
    except Exception as exc:
        print(
            "Dependency Intelligence project linking failed: "
            f"{type(exc).__name__}: {exc}"
        )
        raise HTTPException(
            status_code=500,
            detail="Dependency analysis could not be linked.",
        ) from exc


@router.post("/analyses/{analysis_id}/unlink")
def unlink_dependency_analysis(
    analysis_id: str,
    user: dict = Depends(current_user),
):
    """Remove the explicit project association without deleting the analysis."""
    workspace_id = _workspace(user)

    try:
        report = get_report(workspace_id, analysis_id)
        if not report:
            raise HTTPException(
                status_code=404,
                detail="Dependency analysis was not found in this workspace.",
            )

        report.pop("arena_project_link", None)

        if not update_report(workspace_id, analysis_id, report):
            raise HTTPException(
                status_code=404,
                detail="Dependency analysis was not found in this workspace.",
            )

        return {"unlinked": True, "analysis_id": analysis_id}

    except HTTPException:
        raise
    except Exception as exc:
        print(
            "Dependency Intelligence unlink failed: "
            f"{type(exc).__name__}: {exc}"
        )
        raise HTTPException(
            status_code=500,
            detail="Dependency analysis could not be unlinked.",
        ) from exc


@router.delete("/analyses/{analysis_id}")
def delete_dependency_analysis(
    analysis_id: str,
    user: dict = Depends(current_user),
):
    workspace_id = _workspace(user)

    try:
        deleted = delete_report(workspace_id, analysis_id)
        if not deleted:
            raise HTTPException(
                status_code=404,
                detail="Dependency analysis was not found in this workspace.",
            )
    except HTTPException:
        raise
    except Exception as exc:
        print(
            "Dependency Intelligence deletion failed: "
            f"{type(exc).__name__}: {exc}"
        )
        raise HTTPException(
            status_code=500,
            detail="Dependency analysis could not be deleted.",
        ) from exc

    cleanup_pending = False
    try:
        remove_asset(workspace_id, analysis_id)
    except Exception as exc:
        cleanup_pending = True
        print(
            "Dependency Intelligence quota cleanup pending: "
            f"{type(exc).__name__}"
        )

    return {
        "deleted": True,
        "analysis_id": analysis_id,
        "quota_released": not cleanup_pending,
        "cleanup_pending": cleanup_pending,
        "message": (
            "Dependency analysis deleted successfully."
            if not cleanup_pending
            else "Report deleted. Storage accounting cleanup is pending."
        ),
    }


@router.get("/analyses/{analysis_id}")
def get_dependency_analysis(
    analysis_id: str,
    user: dict = Depends(current_user),
):
    workspace_id = _workspace(user)

    try:
        report = get_report(workspace_id, analysis_id)
    except Exception as exc:
        print(
            "Dependency Intelligence retrieval failed: "
            f"{type(exc).__name__}: {exc}"
        )
        raise HTTPException(
            status_code=500,
            detail="Dependency analysis could not be loaded.",
        ) from exc

    if not report:
        raise HTTPException(
            status_code=404,
            detail="Dependency analysis was not found in this workspace.",
        )

    return report


def _get_dependency_report(
    workspace_id: str,
    analysis_id: str,
):
    """Internal workspace-scoped report lookup used by OpenVEX evidence."""
    return get_report(workspace_id, analysis_id)


# Workspace-scoped source selection and analysis of existing project snapshots.
from dependency_project_routes import router as dependency_project_router

router.include_router(dependency_project_router)