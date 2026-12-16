
import asyncio
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import uuid
import zipfile
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:
    pass

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    File,
    HTTPException,
    Query,
    Request,
    UploadFile,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse

from project_ingestion import extract_project_zip
from production_readiness import assess_project
from arena_pipeline import AssessmentCancelled, run_arena
from auth_routes import current_user
from auth_service import get_user, verify_token
from workspace_usage import get_workspace_usage, register_directory, remove_asset
from assessment_store import (
    append_assessment_event,
    complete_assessment,
    create_assessment,
    fail_assessment,
    get_assessment,
    get_assessment_for_workspace,
    list_assessments_for_workspace,
    list_assessment_events,
    list_assessments,
    request_cancel_assessment,
    cancel_assessment,
    recover_interrupted_assessments,
)


app = FastAPI(
    title="ARENA",
    description="Autonomous Red-Team Evolution & Robustness Engine",
    version="1.3.0",
)

_default_cors_origins = ["http://localhost:5173", "http://127.0.0.1:5173"]
_allowed_origins = [
    origin.strip().rstrip("/")
    for origin in os.getenv("ARENA_ALLOWED_ORIGINS", ",".join(_default_cors_origins)).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

UPLOAD_DIRECTORY = (
    Path(__file__).resolve().parent
    / "workspace"
    / "api_uploads"
)
UPLOAD_DIRECTORY.mkdir(parents=True, exist_ok=True)

READINESS_JOB_DB = Path(__file__).resolve().parent / "workspace" / "production_readiness_jobs.sqlite3"
READINESS_JOB_DB.parent.mkdir(parents=True, exist_ok=True)

# In-process cancellation signals. The persisted status remains the source of truth.
ASSESSMENT_CANCEL_EVENTS = {}
ASSESSMENT_CANCEL_LOCK = threading.Lock()


def _readiness_db():
    connection = sqlite3.connect(READINESS_JOB_DB, timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("""
        CREATE TABLE IF NOT EXISTS production_readiness_jobs (
            assessment_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            filename TEXT NOT NULL,
            project_path TEXT,
            project_id TEXT,
            files_extracted INTEGER,
            report_json TEXT,
            error TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS production_readiness_fix_proposals (
            proposal_id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL,
            finding_id TEXT NOT NULL,
            relative_path TEXT NOT NULL,
            original_sha256 TEXT NOT NULL,
            original_content TEXT NOT NULL,
            proposed_content TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PROPOSED',
            output_zip TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)
    columns = {row["name"] for row in connection.execute("PRAGMA table_info(production_readiness_jobs)").fetchall()}
    if "workspace_id" not in columns:
        connection.execute("ALTER TABLE production_readiness_jobs ADD COLUMN workspace_id TEXT NOT NULL DEFAULT ''")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_readiness_workspace ON production_readiness_jobs(workspace_id, created_at DESC)")
    connection.commit()
    return connection


def _readiness_job_payload(row):
    if row is None:
        return None
    payload = {
        "assessment_id": row["assessment_id"],
        "status": row["status"],
        "filename": row["filename"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "error": row["error"],
    }
    if row["report_json"]:
        try:
            payload["report"] = json.loads(row["report_json"])
        except (TypeError, json.JSONDecodeError):
            payload["report"] = None
    else:
        payload["report"] = None
    return payload


def run_production_readiness_job(assessment_id, project_path, filename, project_id, files_extracted):
    """Run one readiness review and persist its result independently of the browser."""
    connection = _readiness_db()
    try:
        report = assess_project(Path(project_path), filename=filename)
        report.setdefault("project", {}).update({
            "project_id": project_id,
            "filename": filename,
            "files_extracted": files_extracted,
        })
        connection.execute(
            "UPDATE production_readiness_jobs SET status=?, report_json=?, error=NULL, updated_at=CURRENT_TIMESTAMP WHERE assessment_id=?",
            ("COMPLETED", json.dumps(report, ensure_ascii=False, default=str), assessment_id),
        )
        connection.commit()
    except Exception as exc:
        print(f"Production Readiness job {assessment_id} failed: {type(exc).__name__}: {exc}")
        connection.execute(
            "UPDATE production_readiness_jobs SET status=?, error=?, updated_at=CURRENT_TIMESTAMP WHERE assessment_id=?",
            ("FAILED", f"{type(exc).__name__}: {str(exc)[:500]}", assessment_id),
        )
        connection.commit()
    finally:
        connection.close()


@app.on_event("startup")
def recover_interrupted_assessments_on_restart():
    """Never leave an assessment looking RUNNING after its worker process restarted."""
    recovered = recover_interrupted_assessments()
    if recovered:
        print(f"Marked {recovered} interrupted ARENA assessment(s) for recovery.")


@app.on_event("startup")
def recover_interrupted_readiness_jobs():
    """Mark jobs interrupted by a server restart; completed reports remain available."""
    connection = _readiness_db()
    try:
        connection.execute(
            "UPDATE production_readiness_jobs SET status='INTERRUPTED', error='The API process restarted before this review completed. Re-run the review.', updated_at=CURRENT_TIMESTAMP WHERE status='RUNNING'"
        )
        connection.commit()
    finally:
        connection.close()


def record_event(
    assessment_id,
    event_type,
    status,
    message,
    stage=None,
    details=None,
):
    """Persist an event without allowing logging errors to crash ARENA."""
    try:
        return append_assessment_event(
            assessment_id=assessment_id,
            event_type=event_type,
            status=status,
            message=message,
            stage=stage,
            details=details,
        )
    except Exception as exc:
        print(f"Warning: unable to persist ARENA event: {exc}")
        return None


def run_assessment_task(
    assessment_id,
    project_path,
    project_metadata,
):
    """Execute the pipeline after the upload response has been returned."""

    record_event(
        assessment_id,
        "assessment",
        "RUNNING",
        "ARENA assessment execution started.",
        details=project_metadata,
    )

    cancel_event = ASSESSMENT_CANCEL_EVENTS.get(assessment_id)

    def event_callback(event):
        # Every pipeline event is a cooperative cancellation checkpoint.
        if cancel_event is not None and cancel_event.is_set():
            raise AssessmentCancelled("Assessment cancellation requested.")
        record_event(
            assessment_id=assessment_id,
            event_type=event.get("event_type", "stage"),
            status=event.get("status", "UNKNOWN"),
            message=event.get("message", ""),
            stage=event.get("stage"),
            details=event.get("details"),
        )

    try:
        arena_result = run_arena(
            project_path,
            event_callback=event_callback,
        )

        if cancel_event is not None and cancel_event.is_set():
            raise AssessmentCancelled("Assessment cancellation requested.")

        completed = complete_assessment(
            assessment_id,
            arena_result,
        )
        if not completed:
            if cancel_event is not None and cancel_event.is_set():
                raise AssessmentCancelled("Assessment cancellation requested.")
            raise RuntimeError("Assessment state changed before completion could be saved.")

        record_event(
            assessment_id,
            "assessment",
            "COMPLETED",
            "ARENA assessment execution finished.",
            details={
                "result_status": arena_result.get(
                    "status", "UNKNOWN"
                ),
            },
        )

    except AssessmentCancelled:
        cancel_assessment(assessment_id)
        record_event(
            assessment_id,
            "assessment",
            "CANCELLED",
            "Assessment stopped by user. Completed stage evidence has been retained.",
            details={"cancelled": True},
        )
    except Exception as exc:
        current = get_assessment(assessment_id) or {}
        current_status = str((current.get("assessment") or {}).get("status") or "").upper()
        cancellation_was_requested = (
            (cancel_event is not None and cancel_event.is_set())
            or current_status == "CANCEL_REQUESTED"
        )
        if cancellation_was_requested:
            cancel_assessment(assessment_id)
            record_event(
                assessment_id,
                "assessment",
                "CANCELLED",
                "Assessment stopped by user. Completed stage evidence has been retained.",
                details={"cancelled": True},
            )
        else:
            print(
                f"ARENA assessment {assessment_id} failed: {exc}"
            )

            try:
                fail_assessment(assessment_id, exc)
            except Exception as store_exc:
                print(
                    "Warning: unable to persist assessment failure: "
                    f"{store_exc}"
                )

            record_event(
                assessment_id,
                "assessment",
                "FAILED",
                "ARENA assessment execution failed.",
                details={"error": str(exc)},
            )
    finally:
        with ASSESSMENT_CANCEL_LOCK:
            ASSESSMENT_CANCEL_EVENTS.pop(assessment_id, None)


@app.get("/")
def root():
    return {
        "name": "ARENA",
        "tagline": "If AI can create it, ARENA can challenge it.",
        "status": "online",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/arena/usage")
def workspace_usage(user: dict = Depends(current_user)):
    workspace_id = str(user.get("workspace_id") or "")
    if not workspace_id:
        raise HTTPException(status_code=403, detail="Your account has no active workspace.")
    return get_workspace_usage(workspace_id)


@app.get("/arena/assessments")
def assessment_history(
    limit: int = Query(default=25, ge=1, le=100),
    user: dict = Depends(current_user),
):
    workspace_id = str(user.get("workspace_id") or "")
    if not workspace_id:
        raise HTTPException(status_code=403, detail="Your account has no active workspace.")
    return {"assessments": list_assessments_for_workspace(workspace_id, limit=limit)}


@app.get("/arena/assessments/{assessment_id}/events")
async def assessment_event_stream(
    assessment_id: str,
    request: Request,
    after_event_id: int = Query(default=0, ge=0),
    access_token: str = Query(..., min_length=20),
):
    """
    Stream persisted events using Server-Sent Events (SSE).

    Reconnection is supported through after_event_id or Last-Event-ID.
    """

    claims = verify_token(access_token)
    user = get_user(claims["sub"]) if claims else None
    workspace_id = str((user or {}).get("workspace_id") or "")
    record = get_assessment_for_workspace(assessment_id, workspace_id) if workspace_id else None
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found.")

    last_event_header = request.headers.get("last-event-id")

    if last_event_header and last_event_header.isdigit():
        after_event_id = max(
            after_event_id,
            int(last_event_header),
        )

    async def event_generator():
        nonlocal after_event_id

        while True:
            if await request.is_disconnected():
                break

            try:
                events = list_assessment_events(
                    assessment_id,
                    after_event_id=after_event_id,
                    limit=200,
                )
            except Exception as exc:
                payload = {
                    "event_type": "stream",
                    "status": "ERROR",
                    "message": "Unable to retrieve assessment events.",
                    "details": {"error": str(exc)},
                }

                yield (
                    "event: stream_error\n"
                    f"data: {json.dumps(payload)}\n\n"
                )
                break

            for event in events:
                after_event_id = max(
                    after_event_id,
                    int(event["event_id"]),
                )

                yield (
                    f"id: {event['event_id']}\n"
                    f"event: {event['event_type']}\n"
                    f"data: {json.dumps(event, default=str)}\n\n"
                )

            # Check the persisted assessment state after draining
            # available events so the final event is not missed.
            current = get_assessment_for_workspace(assessment_id, workspace_id)

            if current is None:
                break

            current_status = str(
                (current.get("assessment") or {}).get("status", "")
            ).upper()

            if current_status in {
                "COMPLETED",
                "FAILED",
                "CANCELLED",
                "SAFE_STOP",
                "ROBUST",
                "REPAIR_SUCCESSFUL",
                "SIMULATED_RETEST_PASS",
                "SIMULATED_REPAIR_SCENARIO_PASS",
                "WEAKNESS_REMAINS",
                "UNVERIFIED",
                "NO_WEAKNESS_DEMONSTRATED",
            }:
                # Fetch once more in case a terminal event was written
                # between the first event query and the state check.
                final_events = list_assessment_events(
                    assessment_id,
                    after_event_id=after_event_id,
                    limit=200,
                )

                for event in final_events:
                    after_event_id = max(
                        after_event_id,
                        int(event["event_id"]),
                    )

                    yield (
                        f"id: {event['event_id']}\n"
                        f"event: {event['event_type']}\n"
                        f"data: {json.dumps(event, default=str)}\n\n"
                    )

                break

            if not events:
                yield ": keep-alive\n\n"

            await asyncio.sleep(0.5)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@app.get("/arena/assessments/{assessment_id}")
def assessment_details(assessment_id: str, user: dict = Depends(current_user)):
    record = get_assessment_for_workspace(assessment_id, str(user.get("workspace_id") or ""))

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="Assessment not found.",
        )

    return record


@app.post("/arena/assessments/{assessment_id}/cancel")
def cancel_running_assessment(assessment_id: str, user: dict = Depends(current_user)):
    """Request a safe stop for an active assessment."""
    record = get_assessment_for_workspace(assessment_id, str(user.get("workspace_id") or ""))
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found.")

    status = str(record.get("assessment", {}).get("status") or "").upper()
    if status == "CANCELLED":
        return {"success": True, "status": "CANCELLED", "message": "Assessment is already cancelled."}
    if status == "CANCEL_REQUESTED":
        return {"success": True, "status": "CANCEL_REQUESTED", "message": "Cancellation is already being processed."}
    if status in {"COMPLETED", "FAILED", "INTERRUPTED", "SAFE_STOP", "ROBUST", "UNVERIFIED", "NO_WEAKNESS_DEMONSTRATED", "WEAKNESS_REMAINS"}:
        return {"success": False, "status": status, "message": "This assessment is no longer running."}

    accepted = request_cancel_assessment(assessment_id)
    if not accepted:
        latest = get_assessment(assessment_id)
        latest_status = str((latest or {}).get("assessment", {}).get("status") or "UNKNOWN").upper()
        return {
            "success": latest_status == "CANCELLED",
            "status": latest_status,
            "message": "Assessment is no longer running.",
        }

    with ASSESSMENT_CANCEL_LOCK:
        cancel_event = ASSESSMENT_CANCEL_EVENTS.get(assessment_id)
        if cancel_event is None:
            cancel_event = threading.Event()
            ASSESSMENT_CANCEL_EVENTS[assessment_id] = cancel_event
        cancel_event.set()

    record_event(
        assessment_id,
        "assessment",
        "CANCEL_REQUESTED",
        "Stop requested. ARENA will stop at the next safe execution checkpoint.",
        details={"cancel_requested": True},
    )
    return {
        "success": True,
        "status": "CANCEL_REQUESTED",
        "message": "Stop requested. The current in-flight operation may finish before execution stops.",
    }


@app.post("/arena/upload", status_code=202)
async def upload_project(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    user: dict = Depends(current_user),
):
    filename = Path(file.filename or "").name

    if not filename.lower().endswith(".zip"):
        raise HTTPException(
            status_code=400,
            detail="Only ZIP project files are supported.",
        )

    temp_path = None
    ingestion = None
    assessment_created = False
    usage_registered = False
    assessment_id = str(uuid.uuid4())

    try:
        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=".zip",
            dir=UPLOAD_DIRECTORY,
        ) as temp_file:
            temp_path = Path(temp_file.name)

            while True:
                chunk = await file.read(1024 * 1024)

                if not chunk:
                    break

                temp_file.write(chunk)

        ingestion = extract_project_zip(temp_path)
        usage_result = register_directory(
            str(user.get("workspace_id") or ""), str(ingestion["project_id"]),
            "security_command_projects", ingestion["project_path"],
        )
        if not usage_result.get("accepted"):
            shutil.rmtree(ingestion["project_path"], ignore_errors=True)
            raise HTTPException(status_code=413, detail="Free plan storage limit exceeded. Upgrade your plan or remove stored project data.")
        usage_registered = True

        create_assessment(
            assessment_id=assessment_id,
            project_id=ingestion["project_id"],
            filename=filename,
            files_extracted=ingestion["file_count"],
            workspace_id=str(user.get("workspace_id") or ""),
        )
        assessment_created = True

        project_metadata = {
            "project_id": ingestion["project_id"],
            "filename": filename,
            "files_extracted": ingestion["file_count"],
            "project_path": str(ingestion["project_path"]),
        }

        record_event(
            assessment_id,
            "assessment",
            "QUEUED",
            "Project accepted; assessment queued for execution.",
            details=project_metadata,
        )

        with ASSESSMENT_CANCEL_LOCK:
            ASSESSMENT_CANCEL_EVENTS[assessment_id] = threading.Event()

        background_tasks.add_task(
            run_assessment_task,
            assessment_id,
            str(ingestion["project_path"]),
            project_metadata,
        )

        return {
            "success": True,
            "assessment_id": assessment_id,
            "status": "RUNNING",
            "project": project_metadata,
        }

    except HTTPException:
        if usage_registered and ingestion:
            remove_asset(str(user.get("workspace_id") or ""), str(ingestion["project_id"]))
            shutil.rmtree(ingestion["project_path"], ignore_errors=True)
        raise

    except ValueError as exc:
        if usage_registered and ingestion:
            remove_asset(str(user.get("workspace_id") or ""), str(ingestion["project_id"]))
            shutil.rmtree(ingestion["project_path"], ignore_errors=True)
        if assessment_created:
            try:
                fail_assessment(assessment_id, exc)
            except Exception:
                pass

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )

    except Exception as exc:
        if usage_registered and ingestion:
            remove_asset(str(user.get("workspace_id") or ""), str(ingestion["project_id"]))
            shutil.rmtree(ingestion["project_path"], ignore_errors=True)
        if assessment_created:
            try:
                fail_assessment(assessment_id, exc)
            except Exception:
                pass

            record_event(
                assessment_id,
                "assessment",
                "FAILED",
                "Unable to queue the assessment.",
                details={"error": str(exc)},
            )

        raise HTTPException(
            status_code=500,
            detail=f"Unable to start ARENA assessment: {exc}",
        )

    finally:
        await file.close()

        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


# ============================================================
# PRODUCTION READINESS (ISOLATED FROM SECURITY COMMAND CENTER)
# ============================================================

@app.post("/arena/production-readiness/assess", status_code=202)
async def production_readiness_assessment(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    user: dict = Depends(current_user),
):
    """Queue an isolated, persistent readiness review and return its job ID."""
    filename = Path(file.filename or "project.zip").name
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only ZIP project files are supported.")

    temp_path = None
    ingestion = None
    usage_registered = False
    workspace_id = str(user.get("workspace_id") or "")
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".zip", dir=UPLOAD_DIRECTORY) as temp_file:
            temp_path = Path(temp_file.name)
            total = 0
            max_upload_bytes = 40 * 1024 * 1024
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_upload_bytes:
                    raise HTTPException(status_code=413, detail="ZIP exceeds the 40 MB upload limit.")
                temp_file.write(chunk)

        if total == 0:
            raise HTTPException(status_code=400, detail="The uploaded ZIP is empty.")

        ingestion = extract_project_zip(temp_path)
        usage_result = register_directory(
            workspace_id, str(ingestion["project_id"]),
            "production_readiness_projects", ingestion["project_path"],
        )
        if not usage_result.get("accepted"):
            shutil.rmtree(ingestion["project_path"], ignore_errors=True)
            raise HTTPException(status_code=413, detail="Free plan storage limit exceeded. Upgrade your plan or remove stored project data.")
        usage_registered = True
        assessment_id = str(uuid.uuid4())
        connection = _readiness_db()
        try:
            connection.execute(
                "INSERT INTO production_readiness_jobs (assessment_id, status, filename, project_path, project_id, files_extracted, workspace_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (assessment_id, "RUNNING", filename, str(ingestion["project_path"]), str(ingestion.get("project_id") or ""), int(ingestion.get("file_count") or 0), workspace_id),
            )
            connection.commit()
        finally:
            connection.close()

        background_tasks.add_task(
            run_production_readiness_job,
            assessment_id,
            str(ingestion["project_path"]),
            filename,
            ingestion.get("project_id"),
            ingestion.get("file_count"),
        )
        return {
            "assessment_id": assessment_id,
            "status": "RUNNING",
            "filename": filename,
            "message": "Production Readiness review started. You can safely switch pages or reload; this job is tracked separately.",
        }
    except HTTPException:
        if usage_registered and ingestion:
            remove_asset(workspace_id, str(ingestion["project_id"]))
            shutil.rmtree(ingestion["project_path"], ignore_errors=True)
        raise
    except ValueError as exc:
        if usage_registered and ingestion:
            remove_asset(workspace_id, str(ingestion["project_id"]))
            shutil.rmtree(ingestion["project_path"], ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        if usage_registered and ingestion:
            remove_asset(workspace_id, str(ingestion["project_id"]))
            shutil.rmtree(ingestion["project_path"], ignore_errors=True)
        print(f"Production Readiness assessment could not start: {type(exc).__name__}: {exc}")
        raise HTTPException(status_code=500, detail="Production Readiness review could not start. The Security Command Center pipeline was not run.")
    finally:
        await file.close()
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


@app.get("/arena/production-readiness/assessments/{assessment_id}")
def get_production_readiness_assessment(assessment_id: str, user: dict = Depends(current_user)):
    """Return the persisted status/report only to its owning workspace."""
    connection = _readiness_db()
    try:
        row = connection.execute(
            "SELECT * FROM production_readiness_jobs WHERE assessment_id=? AND workspace_id=?",
            (assessment_id, str(user.get("workspace_id") or "")),
        ).fetchone()
        payload = _readiness_job_payload(row)
    finally:
        connection.close()
    if payload is None:
        raise HTTPException(status_code=404, detail="Production Readiness assessment not found.")
    return payload


# ============================================================
# PRODUCTION CODE INTELLIGENCE — CONSENT-GATED PATCHES
# ============================================================

MAX_SOURCE_PREVIEW_BYTES = 1_000_000
FIX_EXPORT_ROOT = Path(__file__).resolve().parent / "workspace" / "fix_exports"
FIX_EXPORT_ROOT.mkdir(parents=True, exist_ok=True)


def _get_readiness_job_or_404(assessment_id: str, workspace_id: str):
    connection = _readiness_db()
    try:
        row = connection.execute(
            "SELECT * FROM production_readiness_jobs WHERE assessment_id=? AND workspace_id=?",
            (assessment_id, workspace_id),
        ).fetchone()
        payload = _readiness_job_payload(row)
    finally:
        connection.close()
    if not payload:
        raise HTTPException(status_code=404, detail="Production Readiness assessment not found.")
    if str(payload.get("status", "")).upper() != "COMPLETED" or not payload.get("report"):
        raise HTTPException(status_code=409, detail="Source inspection is available only after a completed readiness review.")
    return row, payload


def _safe_project_file(project_path: str, relative_path: str) -> tuple[Path, Path]:
    root = Path(project_path).resolve()
    if not root.exists() or not root.is_dir():
        raise HTTPException(status_code=410, detail="The extracted project workspace is no longer available.")
    rel = Path(relative_path)
    if rel.is_absolute() or not relative_path or any(part in {"..", ""} for part in rel.parts):
        raise HTTPException(status_code=400, detail="Invalid project-relative source path.")
    candidate = root / rel
    # Reject symlinks anywhere along the requested path instead of following them.
    cursor = candidate
    while cursor != root and root in cursor.parents:
        if cursor.is_symlink():
            raise HTTPException(status_code=400, detail="Symbolic links are not supported by the source editor.")
        cursor = cursor.parent
    target = candidate.resolve()
    try:
        target.relative_to(root)
    except ValueError:
        raise HTTPException(status_code=400, detail="Source path escapes the project boundary.")
    if not target.is_file() or target.is_symlink():
        raise HTTPException(status_code=404, detail="Source file was not found in the project workspace.")
    try:
        if target.stat().st_size > MAX_SOURCE_PREVIEW_BYTES:
            raise HTTPException(status_code=413, detail="This file is too large for the interactive source inspector.")
    except OSError:
        raise HTTPException(status_code=404, detail="Source file is unavailable.")
    return root, target


def _finding_for_job(report: dict, finding_id: str, finding_title: str = "") -> dict:
    findings = report.get("findings", [])
    for finding in findings:
        if finding_id and str(finding.get("id")) == str(finding_id):
            return finding
    # Some legacy readiness reports omit IDs. A title fallback is permitted only
    # when it uniquely identifies one finding in this saved report.
    title_matches = [
        finding for finding in findings
        if finding_title and str(finding.get("title") or finding.get("name") or finding.get("message") or "") == finding_title
    ]
    if len(title_matches) == 1:
        return title_matches[0]
    raise HTTPException(status_code=404, detail="Finding could not be uniquely resolved in this saved assessment. Refresh the report and retry source inspection.")


def _fix_unavailable_reason(finding: dict, *, source_available: bool = True) -> str:
    """Return a specific, user-facing explanation for why no safe patch is offered."""
    title = str(finding.get("title") or finding.get("name") or finding.get("message") or "").strip().lower()
    status = str(finding.get("status") or "").strip().lower()

    if not source_available or not finding.get("file") or finding.get("line") in (None, "", 0):
        return (
            "This observation is about a missing control, architecture, or operational evidence—not a confirmed unsafe statement on one exact line. "
            "ARENA found no trustworthy edit location, so it will not invent a file, line, or patch. Use the recommendation to identify the responsible code or platform setting."
        )
    if "debug mode" in title:
        return (
            "ARENA found the issue, but the reported line is not an unambiguous literal debug assignment that can be safely flipped. "
            "The value may be environment-driven, quoted differently, or controlled elsewhere. Set production debug mode explicitly to false and verify the deployed configuration."
        )
    if "tls certificate verification" in title:
        return (
            "The source line does not match a supported, exact TLS option that can be changed without guessing. "
            "Review the request/client configuration and restore certificate validation; if a private CA is required, configure its trust bundle rather than disabling verification."
        )
    if "jwt signature verification" in title:
        return (
            "JWT security depends on the verifier, trusted key, algorithm allowlist, issuer, audience, and expiry checks. "
            "ARENA only proposes a change for an explicit verify_signature=False flag; other patterns need a human-reviewed validation fix."
        )
    if "raw exception details" in title or "exception details" in title:
        return (
            "The detected expression is not a supported direct exception-to-response assignment. Replacing a broader expression could change the API contract or hide useful diagnostics. "
            "Return a stable client-safe message and log sanitized details server-side with a request ID."
        )
    if "sql statement" in title or "sql" in title and "dynamic" in title:
        return (
            "A safe SQL fix requires understanding the query, value types, and input flow. A text-only rewrite could change query semantics or leave an injection path open. "
            "Use parameterized values or ORM-bound parameters, and handle dynamic identifiers with an explicit allowlist."
        )
    if "fast general-purpose hash" in title or ("password" in title and "hash" in title):
        return (
            "Changing this hash call alone could make existing password records unverifiable and does not provide a safe migration. "
            "Use Argon2id, scrypt, or bcrypt with reviewed parameters, and plan a compatibility-aware migration or rehash-on-login flow."
        )
    if "rate limiting" in title or "rate-limit" in title:
        return (
            "Rate limiting is a policy and runtime-control change, not a safe one-line edit. The right limit depends on endpoint, identity, storage, and deployment topology. "
            "Choose and test an endpoint-specific policy; a gateway or platform may already enforce it outside this source archive."
        )
    if "shell-enabled subprocess" in title or "subprocess" in title and "shell" in title:
        return (
            "Disabling shell execution safely usually requires restructuring the command into an argument list and validating each argument. "
            "ARENA will not rewrite the command without confirming how arguments and user-controlled values are constructed."
        )
    if "credential" in title or "secret" in title or "private key" in title or "access key" in title:
        return (
            "Credential remediation can require rotation, environment/configuration changes, and updates to every consumer. "
            "A source-line replacement alone could break the application or leave the credential valid. Rotate exposed credentials and move secrets into an approved secret store."
        )
    if "timeout" in title:
        return (
            "A safe timeout value depends on the operation, client library, and latency budget. ARENA will not guess a number that could cause false failures or leave the request unbounded. "
            "Choose explicit connect/read or total deadlines for this call and review retry behavior."
        )
    if "cors" in title:
        return (
            "The correct CORS policy depends on the trusted browser origins and whether credentials are used. "
            "ARENA will not replace a wildcard with an invented domain; configure the real allowlist for each environment."
        )
    if "container" in title or "docker" in title or "base image" in title:
        return (
            "This deployment finding requires a valid runtime user or reviewed image version/digest. "
            "ARENA cannot safely invent the user, filesystem permissions, or image version; make the change in the deployment configuration and validate it in your build pipeline."
        )
    if "migration" in title or "backup" in title or "recovery" in title or "load/performance" in title or "observability" in title or "health/readiness" in title:
        return (
            "This is an operational-evidence or system-design gap rather than a deterministic source-line defect. "
            "A code edit would not prove the control works; document the owner and validate the control in the deployment environment."
        )
    if "context anchor only" in status or "evidence not found" in status or "not assessed" in status:
        return (
            "The displayed source line is related context only; it is not proof that the control is absent. "
            "ARENA will not patch a contextual line as if it were the defect. Confirm where the control is enforced, including external infrastructure, then update the relevant implementation or evidence."
        )
    return (
        "No reviewed, deterministic patch template matched this exact source line. "
        "ARENA avoids speculative edits because they can change behavior without fixing the underlying risk. Follow the recommendation and review the surrounding control flow before making a change."
    )


def _build_safe_fix(relative_path: str, content: str, finding: dict):
    """Build a narrowly-scoped one-line fix only for explicit, deterministic patterns."""
    title = str(finding.get("title") or "").strip().lower()
    line_no = finding.get("line")
    # bool is a subclass of int; reject it explicitly. Do not guess stale/malformed locations.
    if isinstance(line_no, bool) or not isinstance(line_no, int) or line_no < 1:
        return None
    if not isinstance(content, str) or not content:
        return None

    lines = content.splitlines(keepends=True)
    if line_no > len(lines):
        return None
    old_line = lines[line_no - 1]
    raw = old_line.rstrip("\r\n")
    ending = old_line[len(raw):]
    replacement = None
    patch_title = summary = risk_note = ""

    # 1) Debug setting: only flip a literal assignment, never environment lookups or expressions.
    if "debug mode appears enabled" in title:
        pattern = r"^(\s*(?:DEBUG|debug)\s*(?:=|:)\s*)(True|False|true|false|1|0|['\"]true['\"])(\s*(?:#.*)?)$"
        match = re.match(pattern, raw, re.IGNORECASE)
        if not match:
            return None
        literal = match.group(2)
        if literal.lower() in {"false", "0", "'false'", '"false"'}:
            return None
        if literal == "True":
            false_literal = "False"
        elif literal == "true":
            false_literal = "false"
        elif literal == "1":
            false_literal = "0"
        elif literal in {"'true'", '"true"'}:
            false_literal = literal[0] + "false" + literal[-1]
        else:
            return None
        replacement = match.group(1) + false_literal + match.group(3)
        patch_title = "Disable the explicit debug setting"
        summary = "Change this exact literal debug assignment to its false value in the proposed copy."
        risk_note = "This may change local-development behavior. Confirm the setting is intended for production and check whether another environment-specific setting overrides it."

    # 2) TLS: only well-known explicit options; do not rewrite custom certificate callbacks.
    elif "tls certificate verification" in title:
        match = re.search(r"\bverify\s*=\s*(False|false)\b", raw)
        if match:
            value = "True" if match.group(1) == "False" else "true"
            replacement = raw[:match.start(1)] + value + raw[match.end(1):]
        else:
            match = re.search(r"(\brejectUnauthorized\s*:\s*)(false|False)\b", raw)
            if match:
                replacement = raw[:match.start(2)] + "true" + raw[match.end(2):]
        if replacement is None:
            return None
        patch_title = "Restore TLS certificate verification"
        summary = "Enable certificate verification for the exact TLS option detected on this line."
        risk_note = "The remote service must present a valid certificate. If a private CA is used, configure its CA bundle; do not disable certificate validation to work around trust errors."

    # 3) JWT: flip only an explicit verification boolean. Never invent signing algorithms or keys.
    elif "jwt signature verification" in title:
        match = re.search(r"(\bverify_signature\s*=\s*)(False|false)\b", raw)
        if match:
            replacement = raw[:match.start(2)] + ("True" if match.group(2) == "False" else "true") + raw[match.end(2):]
        else:
            match = re.search(r"(['\"]verify_signature['\"]\s*:\s*)(False|false)\b", raw)
            if match:
                replacement = raw[:match.start(2)] + ("True" if match.group(2) == "False" else "true") + raw[match.end(2):]
        if replacement is None:
            return None
        patch_title = "Enable JWT signature verification"
        summary = "Change the explicit verify_signature flag to true in the proposed copy."
        risk_note = "This flag alone is not complete JWT validation. Confirm the signing key, explicit algorithm allowlist, issuer, audience, and expiry checks in the surrounding verifier."

    # 4) Exception detail: replace only direct exception expressions in response-like keyword arguments.
    elif "raw exception details" in title or "exception details" in title:
        pattern = r"(\b(?:detail|message|error)\s*=\s*)(str\(\s*(?:exc|e|err|exception)\s*\)|(?:exc|e|err|exception)\.message)"
        match = re.search(pattern, raw, re.IGNORECASE)
        if not match:
            return None
        replacement = raw[:match.start(2)] + '"Internal server error"' + raw[match.end(2):]
        patch_title = "Return a generic client-facing error"
        summary = "Replace the direct exception-to-response expression with a stable generic message."
        risk_note = "Use this only for an internal error response. Log sanitized diagnostic details server-side with a request ID, and make sure the original exception is not exposed through another response field."

    # 5) HTTP timeout: only flat, single-line requests calls with no nested expressions.
    # The narrow pattern avoids editing calls whose argument boundaries are ambiguous.
    elif "http request may lack an explicit timeout" in title:
        match = re.search(r"\b(requests\.(?:get|post|put|delete|patch|request)\s*\([^()\n]*)(\)\s*(?:#.*)?)$", raw)
        if not match or re.search(r"\btimeout\s*=", match.group(1), re.IGNORECASE):
            return None
        prefix = match.group(1)
        separator = "" if prefix.rstrip().endswith("(") else ", "
        replacement = prefix + separator + "timeout=10" + match.group(2)
        patch_title = "Add a bounded HTTP request timeout"
        summary = "Add timeout=10 seconds to this simple requests call so it cannot wait indefinitely at the client layer."
        risk_note = "Ten seconds is a conservative default, not a universal service-level objective. Tune it for the endpoint and consider separate connect/read timeouts and bounded retries where appropriate. This template intentionally skips nested or multiline calls."

    # 6) Debug logging: lower only explicit DEBUG level configuration to INFO.
    elif "debug-level logging configured" in title:
        patterns = (
            (r"(\blogging\.basicConfig\s*\([^()\n]*\blevel\s*=\s*)logging\.DEBUG\b", "logging.INFO"),
            (r"(\.(?:setLevel)\s*\(\s*)logging\.DEBUG\b", "logging.INFO"),
            (r"(\blevel\s*=\s*)logging\.DEBUG\b", "logging.INFO"),
        )
        for pattern, value in patterns:
            match = re.search(pattern, raw)
            if match:
                replacement = raw[:match.end(1)] + value + raw[match.end(1) + len("logging.DEBUG"):]
                break
        if replacement is None:
            return None
        patch_title = "Reduce explicit debug-level logging"
        summary = "Change the detected literal logging level from DEBUG to INFO on this line."
        risk_note = "INFO may still expose sensitive data if messages are poorly designed. Review log contents and keep detailed diagnostics restricted to appropriate environments."

    # 7) shell=True: change only subprocess calls whose first argument is a literal list.
    # String commands and complex expressions remain manual because shell semantics may be relied on.
    elif "shell-enabled subprocess invocation" in title:
        if not re.search(r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\(\s*\[", raw):
            return None
        match = re.search(r"\bshell\s*=\s*True\b", raw)
        if not match:
            return None
        replacement = raw[:match.start()] + "shell=False" + raw[match.end():]
        patch_title = "Disable shell execution for a literal argument list"
        summary = "Set shell=False for this subprocess call because its command is already expressed as a literal argument list."
        risk_note = "Review the call's expected behavior and test it after applying. This rule deliberately does not rewrite string commands, interpolated commands, or calls where the argument list is not explicit."

    else:
        return None

    if replacement is None or replacement == raw or "\n" in replacement or "\r" in replacement:
        return None
    proposed = lines.copy()
    proposed[line_no - 1] = replacement + ending
    return {
        "title": patch_title,
        "summary": summary,
        "risk_note": risk_note,
        "line": line_no,
        "original_line": raw,
        "proposed_line": replacement,
        "proposed_content": "".join(proposed),
    }


@app.get("/arena/production-readiness/assessments/{assessment_id}/source")
def production_readiness_source_preview(
    assessment_id: str,
    finding_id: str = "",
    finding_title: str = Query(default="", max_length=500),
    user: dict = Depends(current_user),
):
    """Return a bounded source window or a structured no-source explanation."""
    row, payload = _get_readiness_job_or_404(assessment_id, str(user.get("workspace_id") or ""))
    finding = _finding_for_job(payload["report"], finding_id, finding_title)
    relative_path = finding.get("file") or finding.get("source_file") or finding.get("path")
    line_no = finding.get("line") or finding.get("line_number")
    if isinstance(line_no, str) and line_no.strip().isdigit():
        line_no = int(line_no.strip())
    # Many readiness observations describe architecture or missing evidence rather
    # than a specific source line. Return a typed, successful response so the UI
    # can explain this case instead of presenting it as a failed source request.
    if not relative_path or not isinstance(line_no, int) or line_no < 1:
        return {
            "assessment_id": assessment_id,
            "source_available": False,
            "finding": {
                "id": finding.get("id"),
                "title": finding.get("title"),
                "severity": finding.get("severity"),
                "status": finding.get("status"),
                "recommendation": finding.get("recommendation"),
                "impact": finding.get("impact"),
            },
            "source": None,
            "fix_available": False,
            "fix_unavailable_reason": _fix_unavailable_reason(finding, source_available=False),
            "reason": _fix_unavailable_reason(finding, source_available=False),
        }
    root, target = _safe_project_file(row["project_path"], str(relative_path))
    try:
        content = target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        raise HTTPException(status_code=404, detail="Could not read the source file.")
    lines = content.splitlines()
    if line_no < 1 or line_no > len(lines):
        raise HTTPException(status_code=409, detail="The reported line no longer matches the extracted source file.")
    start = max(1, line_no - 4)
    end = min(len(lines), line_no + 4)
    # Avoid echoing suspected credentials or private keys back into the UI.
    sensitive = any(word in str(finding.get("title", "")).lower() for word in ("credential", "private key", "service token", "access key", "secret"))
    window = []
    for number in range(start, end + 1):
        text = lines[number - 1]
        if sensitive:
            text = "[REDACTED BY ARENA — sensitive finding; inspect the source locally]"
        window.append({"line": number, "text": text, "is_target": number == line_no})
    content_bytes = content.encode("utf-8")
    fix = _build_safe_fix(str(relative_path), content, finding)
    return {
        "assessment_id": assessment_id,
        "source_available": True,
        "finding": {"id": finding.get("id"), "title": finding.get("title"), "severity": finding.get("severity"), "status": finding.get("status"), "file": str(relative_path), "line": line_no, "recommendation": finding.get("recommendation"), "impact": finding.get("impact")},
        "source": {"file": str(relative_path), "line": line_no, "start_line": start, "end_line": end, "lines": window},
        "fix_available": bool(fix),
        "fix_unavailable_reason": None if fix else _fix_unavailable_reason(finding, source_available=True),
        "source_sha256": hashlib.sha256(content_bytes).hexdigest(),
    }


@app.post("/arena/production-readiness/assessments/{assessment_id}/fix-proposals")
def create_production_fix_proposal(assessment_id: str, body: dict, user: dict = Depends(current_user)):
    """Create a read-only proposed diff; no project source is modified by this endpoint."""
    finding_id = str(body.get("finding_id", ""))
    if not finding_id:
        raise HTTPException(status_code=400, detail="finding_id is required.")
    row, payload = _get_readiness_job_or_404(assessment_id, str(user.get("workspace_id") or ""))
    finding = _finding_for_job(payload["report"], finding_id)
    relative_path = finding.get("file")
    if not relative_path:
        raise HTTPException(status_code=422, detail="This observation has no source file. No patch can be proposed.")
    root, target = _safe_project_file(row["project_path"], str(relative_path))
    try:
        original_content = target.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        raise HTTPException(status_code=422, detail="The source is not a safely editable UTF-8 text file.")
    fix = _build_safe_fix(str(relative_path), original_content, finding)
    if not fix:
        raise HTTPException(status_code=422, detail=_fix_unavailable_reason(finding, source_available=True))
    proposal_id = str(uuid.uuid4())
    original_hash = hashlib.sha256(original_content.encode("utf-8")).hexdigest()
    connection = _readiness_db()
    try:
        connection.execute(
            "INSERT INTO production_readiness_fix_proposals (proposal_id, assessment_id, finding_id, relative_path, original_sha256, original_content, proposed_content, status) VALUES (?, ?, ?, ?, ?, ?, ?, 'PROPOSED')",
            (proposal_id, assessment_id, finding_id, str(relative_path), original_hash, original_content, fix["proposed_content"]),
        )
        connection.commit()
    finally:
        connection.close()
    return {
        "proposal_id": proposal_id,
        "finding_id": finding_id,
        "file": str(relative_path),
        "line": fix["line"],
        "title": fix["title"],
        "summary": fix["summary"],
        "risk_note": fix["risk_note"],
        "original_line": fix["original_line"],
        "proposed_line": fix["proposed_line"],
        "status": "PROPOSED_ONLY",
        "original_source_unchanged": True,
        "approval_required": True,
    }


@app.post("/arena/production-readiness/assessments/{assessment_id}/fix-proposals/{proposal_id}/apply")
def apply_production_fix_proposal(assessment_id: str, proposal_id: str, body: dict, user: dict = Depends(current_user)):
    """Apply only after explicit consent, into an isolated copy; the uploaded source stays untouched."""
    if body.get("accepted") is not True:
        raise HTTPException(status_code=400, detail="Explicit user acceptance is required before applying a proposed change.")
    connection = _readiness_db()
    try:
        proposal = connection.execute(
            "SELECT * FROM production_readiness_fix_proposals WHERE proposal_id=? AND assessment_id=?",
            (proposal_id, assessment_id),
        ).fetchone()
        job = connection.execute(
            "SELECT * FROM production_readiness_jobs WHERE assessment_id=? AND workspace_id=?",
            (assessment_id, str(user.get("workspace_id") or "")),
        ).fetchone()
        if proposal is None or job is None:
            raise HTTPException(status_code=404, detail="Fix proposal or assessment was not found.")
        if proposal["status"] != "PROPOSED":
            raise HTTPException(status_code=409, detail="This proposal has already been applied or is no longer available.")
        root = Path(job["project_path"]).resolve()
        _, source_file = _safe_project_file(str(root), proposal["relative_path"])
        current_content = source_file.read_text(encoding="utf-8")
        current_hash = hashlib.sha256(current_content.encode("utf-8")).hexdigest()
        if current_hash != proposal["original_sha256"]:
            raise HTTPException(status_code=409, detail="Source changed after the proposal was generated. Re-run the review before applying it.")
        export_dir = (FIX_EXPORT_ROOT / assessment_id / proposal_id).resolve()
        export_dir.parent.mkdir(parents=True, exist_ok=True)
        if export_dir.exists():
            shutil.rmtree(export_dir)
        copy_root = export_dir / "project"
        shutil.copytree(root, copy_root, symlinks=True)
        relative = Path(proposal["relative_path"])
        copied_file = (copy_root / relative).resolve()
        try:
            copied_file.relative_to(copy_root.resolve())
        except ValueError:
            shutil.rmtree(export_dir, ignore_errors=True)
            raise HTTPException(status_code=400, detail="Proposed file path escapes the isolated copy.")
        copied_file.write_text(proposal["proposed_content"], encoding="utf-8", newline="")
        zip_path = export_dir / "arena-approved-patch.zip"
        file_count = 0
        total_bytes = 0
        try:
            with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
                for path in sorted(copy_root.rglob("*")):
                    if path.is_symlink() or not path.is_file():
                        continue
                    file_count += 1
                    total_bytes += path.stat().st_size
                    if file_count > 2_000 or total_bytes > 100 * 1024 * 1024:
                        raise HTTPException(status_code=413, detail="The project copy exceeds the safe export limit (2,000 files / 100 MB). No patch archive was produced.")
                    archive.write(path, path.relative_to(copy_root).as_posix())
        except Exception:
            shutil.rmtree(export_dir, ignore_errors=True)
            raise
        connection.execute(
            "UPDATE production_readiness_fix_proposals SET status='APPLIED_TO_COPY', output_zip=?, updated_at=CURRENT_TIMESTAMP WHERE proposal_id=?",
            (str(zip_path), proposal_id),
        )
        connection.commit()
        return {
            "status": "PATCH_APPLIED_TO_ISOLATED_COPY",
            "proposal_id": proposal_id,
            "finding_id": proposal["finding_id"],
            "file": proposal["relative_path"],
            "original_source_unchanged": True,
            "tests_executed": False,
            "verification_status": "NOT_VERIFIED",
            "download_url": f"/arena/production-readiness/assessments/{assessment_id}/fix-proposals/{proposal_id}/download",
            "message": "The approved change was applied to a separate copy. The original upload was not modified; tests were not executed.",
        }
    finally:
        connection.close()


@app.get("/arena/production-readiness/assessments/{assessment_id}/fix-proposals/{proposal_id}/download")
def download_production_fix_copy(assessment_id: str, proposal_id: str, user: dict = Depends(current_user)):
    connection = _readiness_db()
    try:
        proposal = connection.execute(
            """SELECT p.output_zip, p.status FROM production_readiness_fix_proposals p
            JOIN production_readiness_jobs j ON j.assessment_id=p.assessment_id
            WHERE p.proposal_id=? AND p.assessment_id=? AND j.workspace_id=?""",
            (proposal_id, assessment_id, str(user.get("workspace_id") or "")),
        ).fetchone()
    finally:
        connection.close()
    if not proposal or proposal["status"] != "APPLIED_TO_COPY" or not proposal["output_zip"]:
        raise HTTPException(status_code=404, detail="Approved patch archive is not available.")
    zip_path = Path(proposal["output_zip"]).resolve()
    try:
        zip_path.relative_to(FIX_EXPORT_ROOT.resolve())
    except ValueError:
        raise HTTPException(status_code=400, detail="Export path failed safety validation.")
    if not zip_path.is_file():
        raise HTTPException(status_code=410, detail="The approved patch archive is no longer available.")
    return FileResponse(zip_path, media_type="application/zip", filename="arena-approved-patch.zip")


# GitHub authorization, pinned-source assessments, and consent-gated branch commits
# live in a dedicated module so the existing ZIP and security pipeline stay isolated.

from github_integration.routes import router as github_integration_router
from auth_routes import router as auth_router
from release_intelligence import router as release_intelligence_router
from openvex_intelligence import router as openvex_router
from dependency_intelligence_routes import router as dependency_intelligence_router
from executive_report_routes import router as executive_report_router
from openvex_evidence_routes import router as openvex_evidence_router
from openvex_workflow import router as openvex_workflow_router
from trust_center import router as trust_center_router
from engineering_intelligence import router as engineering_intelligence_router
from project_copilot import router as project_copilot_router

app.include_router(github_integration_router)
app.include_router(auth_router)
app.include_router(release_intelligence_router)
app.include_router(openvex_router)
app.include_router(dependency_intelligence_router)
app.include_router(executive_report_router)
app.include_router(openvex_evidence_router)
app.include_router(openvex_workflow_router)
app.include_router(trust_center_router)
app.include_router(engineering_intelligence_router)
app.include_router(project_copilot_router)




if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "main:app",
        host="127.0.0.1",
        port=8000,
        reload=False,
    )
