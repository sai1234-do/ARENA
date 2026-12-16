
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from error_safety import (
    ASSESSMENT_ERROR_MESSAGE,
    sanitize_event_message,
    sanitize_public_payload,
)


BACKEND_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BACKEND_DIR / "workspace" / "arena_assessments.sqlite3"


def _now():
    return datetime.now(timezone.utc).isoformat()


def _connect():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(
        str(DATABASE_PATH),
        timeout=15,
    )
    connection.row_factory = sqlite3.Row
    return connection


def initialize_store():
    with _connect() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS assessments (
                assessment_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                filename TEXT NOT NULL,
                files_extracted INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                result_status TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT,
                result_json TEXT,
                error TEXT,
                workspace_id TEXT
            )
            """
        )
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(assessments)").fetchall()}
        if "workspace_id" not in columns:
            connection.execute("ALTER TABLE assessments ADD COLUMN workspace_id TEXT")
        # Safely adopt legacy records only when the installation has exactly one
        # workspace. With multiple workspaces, historical ownership is ambiguous.
        auth_db = DATABASE_PATH.parent / "arena_accounts.sqlite3"
        if auth_db.exists():
            try:
                auth_connection = sqlite3.connect(str(auth_db), timeout=5)
                workspaces = auth_connection.execute(
                    "SELECT workspace_id FROM arena_workspaces"
                ).fetchall()
                auth_connection.close()
                if len(workspaces) == 1 and workspaces[0][0]:
                    connection.execute(
                        "UPDATE assessments SET workspace_id=? WHERE workspace_id IS NULL",
                        (workspaces[0][0],),
                    )
            except sqlite3.Error:
                pass
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_assessments_workspace_created
            ON assessments(workspace_id, created_at DESC)
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_assessments_created_at
            ON assessments(created_at DESC)
            """
        )
         
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS assessment_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                event_type TEXT NOT NULL,
                stage TEXT,
                status TEXT NOT NULL,
                message TEXT NOT NULL,
                details_json TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_assessment_events_lookup
            ON assessment_events(assessment_id, event_id)
            """
        )


def append_assessment_event(
    assessment_id,
    event_type,
    status,
    message,
    stage=None,
    details=None,
):
    safe_message = sanitize_event_message(message, status)
    safe_details = sanitize_public_payload(details) if details is not None else None
    details_json = (
        json.dumps(safe_details, ensure_ascii=False, default=str)
        if safe_details is not None
        else None
    )

    with _connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO assessment_events (
                assessment_id,
                created_at,
                event_type,
                stage,
                status,
                message,
                details_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                assessment_id,
                _now(),
                event_type,
                stage,
                status,
                safe_message,
                details_json,
            ),
        )

        event_id = cursor.lastrowid

        row = connection.execute(
            """
            SELECT *
            FROM assessment_events
            WHERE event_id = ?
            """,
            (event_id,),
        ).fetchone()

    return _public_event(row)


def _public_event(row):
    return {
        "event_id": row["event_id"],
        "assessment_id": row["assessment_id"],
        "created_at": row["created_at"],
        "event_type": row["event_type"],
        "stage": row["stage"],
        "status": row["status"],
        "message": sanitize_event_message(row["message"], row["status"]),
        "details": sanitize_public_payload(
            json.loads(row["details_json"]) if row["details_json"] else None
        ),
    }


def list_assessment_events(assessment_id, after_event_id=0, limit=200):
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT *
            FROM assessment_events
            WHERE assessment_id = ?
              AND event_id > ?
            ORDER BY event_id ASC
            LIMIT ?
            """,
            (assessment_id, after_event_id, limit),
        ).fetchall()

    return [_public_event(row) for row in rows]


def create_assessment(
    assessment_id,
    project_id,
    filename,
    files_extracted,
    workspace_id=None,
):
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO assessments (
                assessment_id,
                project_id,
                filename,
                files_extracted,
                status,
                created_at,
                workspace_id
            )
            VALUES (?, ?, ?, ?, 'RUNNING', ?, ?)
            """,
            (
                assessment_id,
                project_id,
                filename,
                files_extracted,
                _now(),
                workspace_id,
            ),
        )


def complete_assessment(
    assessment_id,
    arena_result,
):
    completed_at = _now()
    # Persist only the public-safe result representation. Diagnostic exceptions
    # are logged by the caller and must not be recoverable through API history.
    safe_result = sanitize_public_payload(arena_result)
    result_json = json.dumps(
        safe_result,
        ensure_ascii=False,
        default=str,
    )
    result_status = str(
        arena_result.get("status", "UNKNOWN")
    )

    with _connect() as connection:
        cursor = connection.execute(
            """
            UPDATE assessments
            SET status = 'COMPLETED',
                result_status = ?,
                completed_at = ?,
                result_json = ?,
                error = ?
            WHERE assessment_id = ? AND status = 'RUNNING'
            """,
            (
                result_status,
                completed_at,
                result_json,
                safe_result.get("error") if isinstance(safe_result, dict) else None,
                assessment_id,
            ),
        )
        return cursor.rowcount > 0


def fail_assessment(assessment_id, error):
    with _connect() as connection:
        connection.execute(
            """
            UPDATE assessments
            SET status = 'FAILED',
                completed_at = ?,
                error = ?
            WHERE assessment_id = ? AND status = 'RUNNING'
            """,
            (_now(), ASSESSMENT_ERROR_MESSAGE, assessment_id),
        )


def _public_record(row):
    return {
        "assessment_id": row["assessment_id"],
        "project_id": row["project_id"],
        "filename": row["filename"],
        "files_extracted": row["files_extracted"],
        "status": row["status"],
        "result_status": row["result_status"],
        "created_at": row["created_at"],
        "completed_at": row["completed_at"],
        "error": (
            ASSESSMENT_ERROR_MESSAGE
            if row["error"] or str(row["status"]).upper() == "FAILED"
            else None
        ),
    }


def list_assessments(limit=25):
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT *
            FROM assessments
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [_public_record(row) for row in rows]


def get_assessment(assessment_id):
    with _connect() as connection:
        row = connection.execute(
            """
            SELECT *
            FROM assessments
            WHERE assessment_id = ?
            """,
            (assessment_id,),
        ).fetchone()

    if row is None:
        return None

    record = _public_record(row)
    arena_result = (
        sanitize_public_payload(json.loads(row["result_json"]))
        if row["result_json"]
        else None
    )

    return {
        "assessment": record,
        "project": {
            "project_id": row["project_id"],
            "filename": row["filename"],
            "files_extracted": row["files_extracted"],
        },
        "arena": arena_result,
    }


initialize_store()


def request_cancel_assessment(assessment_id):
    """Move a running assessment into a cancellation-requested state."""
    with _connect() as connection:
        cursor = connection.execute(
            "UPDATE assessments SET status='CANCEL_REQUESTED' WHERE assessment_id=? AND status='RUNNING'",
            (assessment_id,),
        )
        return cursor.rowcount > 0


def cancel_assessment(assessment_id):
    """Persist a terminal cancellation state without overwriting completed work."""
    with _connect() as connection:
        cursor = connection.execute(
            "UPDATE assessments SET status='CANCELLED', completed_at=?, error=NULL WHERE assessment_id=? AND status IN ('RUNNING', 'CANCEL_REQUESTED')",
            (_now(), assessment_id),
        )
        return cursor.rowcount > 0


def recover_interrupted_assessments():
    """Mark assessments left running by an API process restart as interrupted."""
    with _connect() as connection:
        cursor = connection.execute(
            "UPDATE assessments SET status='INTERRUPTED', completed_at=?, error=? WHERE status IN ('RUNNING', 'CANCEL_REQUESTED')",
            (_now(), 'The assessment process stopped before completion. Reopen the record and start a new assessment.',),
        )
        return cursor.rowcount


def get_assessment_for_workspace(assessment_id, workspace_id):
    """Return an assessment only when it belongs to the authenticated workspace."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM assessments WHERE assessment_id=? AND workspace_id=?",
            (assessment_id, workspace_id),
        ).fetchone()
    if row is None:
        return None
    record = _public_record(row)
    arena_result = (
        sanitize_public_payload(json.loads(row["result_json"]))
        if row["result_json"] else None
    )
    return {
        "assessment": record,
        "project": {
            "project_id": row["project_id"],
            "filename": row["filename"],
            "files_extracted": row["files_extracted"],
        },
        "arena": arena_result,
    }


def list_assessments_for_workspace(workspace_id, limit=25):
    with _connect() as connection:
        rows = connection.execute(
            "SELECT * FROM assessments WHERE workspace_id=? ORDER BY created_at DESC LIMIT ?",
            (workspace_id, limit),
        ).fetchall()
    return [_public_record(row) for row in rows]
