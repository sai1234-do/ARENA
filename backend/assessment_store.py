"""MongoDB-backed, workspace-scoped assessment and event persistence."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from threading import Lock

from pymongo import ASCENDING, DESCENDING, ReturnDocument

from error_safety import (
    ASSESSMENT_ERROR_MESSAGE,
    sanitize_event_message,
    sanitize_public_payload,
)
from mongodb_store import get_database

_INDEX_LOCK = Lock()
_INDEXES_READY = False


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _collections():
    """Return assessment collections and create indexes once per process."""
    global _INDEXES_READY
    db = get_database()
    assessments = db["assessments"]
    events = db["assessment_events"]
    counters = db["arena_counters"]
    if not _INDEXES_READY:
        with _INDEX_LOCK:
            if not _INDEXES_READY:
                assessments.create_index(
                    "assessment_id", unique=True, name="uq_assessment_id"
                )
                assessments.create_index(
                    [("workspace_id", ASCENDING), ("created_at", DESCENDING)],
                    name="idx_assessments_workspace_created",
                )
                assessments.create_index(
                    [("created_at", DESCENDING)],
                    name="idx_assessments_created_at",
                )
                events.create_index(
                    [("assessment_id", ASCENDING), ("event_id", ASCENDING)],
                    name="idx_assessment_events_lookup",
                )
                events.create_index("event_id", unique=True, name="uq_assessment_event_id")
                _INDEXES_READY = True
    return assessments, events, counters


def initialize_store() -> None:
    """Ensure MongoDB indexes exist. Kept as an explicit startup hook."""
    _collections()


def _public_event(row: dict) -> dict:
    details = row.get("details_json")
    if isinstance(details, str):
        try:
            details = json.loads(details)
        except (TypeError, ValueError):
            details = None
    return {
        "event_id": row["event_id"],
        "assessment_id": row["assessment_id"],
        "created_at": row["created_at"],
        "event_type": row["event_type"],
        "stage": row.get("stage"),
        "status": row["status"],
        "message": sanitize_event_message(row["message"], row["status"]),
        "details": sanitize_public_payload(details),
    }


def append_assessment_event(
    assessment_id,
    event_type,
    status,
    message,
    stage=None,
    details=None,
):
    assessments, events, counters = _collections()
    safe_message = sanitize_event_message(message, status)
    safe_details = sanitize_public_payload(details) if details is not None else None
    details_json = (
        json.dumps(safe_details, ensure_ascii=False, default=str)
        if safe_details is not None
        else None
    )
    counter = counters.find_one_and_update(
        {"_id": "assessment_event_id"},
        {"$inc": {"seq": 1}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    event = {
        "event_id": int(counter["seq"]),
        "assessment_id": str(assessment_id),
        "created_at": _now(),
        "event_type": str(event_type),
        "stage": stage,
        "status": str(status),
        "message": safe_message,
        "details_json": details_json,
    }
    events.insert_one(event)
    return _public_event(event)


def list_assessment_events(assessment_id, after_event_id=0, limit=200):
    _, events, _ = _collections()
    rows = events.find(
        {
            "assessment_id": str(assessment_id),
            "event_id": {"$gt": int(after_event_id or 0)},
        },
        {"_id": 0},
    ).sort("event_id", ASCENDING).limit(max(1, min(int(limit), 1000)))
    return [_public_event(row) for row in rows]


def create_assessment(
    assessment_id,
    project_id,
    filename,
    files_extracted,
    workspace_id=None,
):
    assessments, _, _ = _collections()
    assessments.insert_one({
        "assessment_id": str(assessment_id),
        "project_id": str(project_id),
        "filename": str(filename),
        "files_extracted": int(files_extracted or 0),
        "status": "RUNNING",
        "result_status": None,
        "created_at": _now(),
        "completed_at": None,
        "result_json": None,
        "error": None,
        "workspace_id": str(workspace_id) if workspace_id else None,
    })


def complete_assessment(assessment_id, arena_result):
    assessments, _, _ = _collections()
    completed_at = _now()
    safe_result = sanitize_public_payload(arena_result)
    result_json = json.dumps(safe_result, ensure_ascii=False, default=str)
    result_status = str(arena_result.get("status", "UNKNOWN"))
    result = assessments.update_one(
        {"assessment_id": str(assessment_id), "status": "RUNNING"},
        {"$set": {
            "status": "COMPLETED",
            "result_status": result_status,
            "completed_at": completed_at,
            "result_json": result_json,
            "error": safe_result.get("error") if isinstance(safe_result, dict) else None,
        }},
    )
    return result.modified_count > 0


def fail_assessment(assessment_id, error):
    assessments, _, _ = _collections()
    assessments.update_one(
        {"assessment_id": str(assessment_id), "status": "RUNNING"},
        {"$set": {
            "status": "FAILED",
            "completed_at": _now(),
            "error": ASSESSMENT_ERROR_MESSAGE,
        }},
    )


def _public_record(row):
    return {
        "assessment_id": row["assessment_id"],
        "project_id": row["project_id"],
        "filename": row["filename"],
        "files_extracted": row["files_extracted"],
        "status": row["status"],
        "result_status": row.get("result_status"),
        "created_at": row["created_at"],
        "completed_at": row.get("completed_at"),
        "error": (
            ASSESSMENT_ERROR_MESSAGE
            if row.get("error") or str(row.get("status", "")).upper() == "FAILED"
            else None
        ),
    }


def _detail_from_row(row):
    if row is None:
        return None
    record = _public_record(row)
    raw_result = row.get("result_json")
    arena_result = (
        sanitize_public_payload(json.loads(raw_result))
        if raw_result else None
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


def list_assessments(limit=25):
    assessments, _, _ = _collections()
    rows = assessments.find({}, {"_id": 0}).sort(
        "created_at", DESCENDING
    ).limit(max(1, min(int(limit), 100)))
    return [_public_record(row) for row in rows]


def get_assessment(assessment_id):
    assessments, _, _ = _collections()
    row = assessments.find_one(
        {"assessment_id": str(assessment_id)}, {"_id": 0}
    )
    return _detail_from_row(row)


def request_cancel_assessment(assessment_id):
    """Move a running assessment into a cancellation-requested state."""
    assessments, _, _ = _collections()
    result = assessments.update_one(
        {"assessment_id": str(assessment_id), "status": "RUNNING"},
        {"$set": {"status": "CANCEL_REQUESTED"}},
    )
    return result.modified_count > 0


def cancel_assessment(assessment_id):
    """Persist a terminal cancellation state without overwriting completed work."""
    assessments, _, _ = _collections()
    result = assessments.update_one(
        {
            "assessment_id": str(assessment_id),
            "status": {"$in": ["RUNNING", "CANCEL_REQUESTED"]},
        },
        {"$set": {
            "status": "CANCELLED",
            "completed_at": _now(),
            "error": None,
        }},
    )
    return result.modified_count > 0


def recover_interrupted_assessments():
    """Mark assessments left running by an API process restart as interrupted."""
    assessments, _, _ = _collections()
    result = assessments.update_many(
        {"status": {"$in": ["RUNNING", "CANCEL_REQUESTED"]}},
        {"$set": {
            "status": "INTERRUPTED",
            "completed_at": _now(),
            "error": "The assessment process stopped before completion. Reopen the record and start a new assessment.",
        }},
    )
    return result.modified_count


def get_assessment_for_workspace(assessment_id, workspace_id):
    """Return an assessment only when it belongs to the authenticated workspace."""
    assessments, _, _ = _collections()
    row = assessments.find_one(
        {
            "assessment_id": str(assessment_id),
            "workspace_id": str(workspace_id),
        },
        {"_id": 0},
    )
    return _detail_from_row(row)


def list_assessments_for_workspace(workspace_id, limit=25):
    assessments, _, _ = _collections()
    rows = assessments.find(
        {"workspace_id": str(workspace_id)}, {"_id": 0}
    ).sort("created_at", DESCENDING).limit(max(1, min(int(limit), 100)))
    return [_public_record(row) for row in rows]
