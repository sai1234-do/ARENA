"""Server-enforced OpenVEX review, approval and publication workflow.

Workflow metadata and audit events are stored separately from the standard
OpenVEX document. Public endpoints expose only the approved OpenVEX JSON and
minimal publication metadata; private evidence and review notes are excluded.
"""
from __future__ import annotations

import json
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from auth_routes import current_user
from auth_service import DATABASE_PATH as AUTH_DB_PATH, create_workspace_invitation
from openvex_intelligence import (
    _connection, _get_row, _workspace, _actor, _now, _validate_openvex,
)

router = APIRouter(prefix="/arena/openvex", tags=["OpenVEX review and publication"])
DB_PATH = Path(__file__).resolve().parent / "workspace" / "openvex_intelligence.sqlite3"


def _ensure_workflow(con: sqlite3.Connection) -> None:
    con.execute("""
        CREATE TABLE IF NOT EXISTS openvex_workflow (
            document_id TEXT PRIMARY KEY,
            workspace_id TEXT NOT NULL,
            submitted_by TEXT,
            submitted_at TEXT,
            submitted_version INTEGER,
            reviewed_by TEXT,
            reviewed_at TEXT,
            decision TEXT,
            rejection_reason TEXT,
            public_id TEXT UNIQUE,
            published_by TEXT,
            published_at TEXT,
            withdrawn_by TEXT,
            withdrawn_at TEXT
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS openvex_workflow_events (
            event_id TEXT PRIMARY KEY,
            workspace_id TEXT NOT NULL,
            document_id TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            from_state TEXT,
            to_state TEXT,
            note TEXT,
            created_at TEXT NOT NULL
        )
    """)
    con.execute("""
        CREATE INDEX IF NOT EXISTS idx_openvex_workflow_events
        ON openvex_workflow_events(workspace_id, document_id, created_at DESC)
    """)


def _event(con, workspace_id: str, document_id: str, actor: str,
           event_type: str, from_state: str | None, to_state: str | None,
           note: str | None = None) -> None:
    con.execute("""
        INSERT INTO openvex_workflow_events
        (event_id, workspace_id, document_id, actor_id, event_type,
         from_state, to_state, note, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (str(uuid.uuid4()), workspace_id, document_id, actor, event_type,
          from_state, to_state, (note or "")[:1000], _now()))


def _is_workspace_owner(user: dict, workspace_id: str) -> bool:
    user_id = _actor(user)
    con = sqlite3.connect(AUTH_DB_PATH, timeout=10)
    try:
        row = con.execute(
            "SELECT 1 FROM arena_workspaces WHERE workspace_id=? AND owner_user_id=?",
            (workspace_id, user_id),
        ).fetchone()
        return row is not None
    finally:
        con.close()


class ReviewDecision(BaseModel):
    reason: str = Field(min_length=5, max_length=1000)


class ReviewerInvitation(BaseModel):
    email: str = Field(min_length=5, max_length=254)

    @field_validator("email")
    @classmethod
    def clean_email(cls, value: str) -> str:
        value = value.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("Enter a valid reviewer email address.")
        return value


@router.post("/team/invitations", status_code=201)
def invite_workspace_reviewer(body: ReviewerInvitation, user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    if not _is_workspace_owner(user, workspace_id):
        raise HTTPException(status_code=403, detail="Only the workspace owner can invite reviewers.")
    try:
        token = create_workspace_invitation(workspace_id, body.email, "reviewer")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "email": body.email,
        "role": "reviewer",
        "expires_in_days": 7,
        "invite_token": token,
        "invite_url": f"/?invite={token}",
        "message": "Share this one-time invitation link with the reviewer. It is valid for seven days and is bound to the invited email.",
    }


@router.post("/documents/{document_id}/submit")
def submit_for_review(document_id: str, user: dict = Depends(current_user)):
    workspace_id, actor = _workspace(user), _actor(user)
    if user.get("workspace_role") != "owner":
        raise HTTPException(status_code=403, detail="Only workspace owners can submit disclosures for review.")
    with _connection() as con:
        _ensure_workflow(con)
        row = _get_row(con, workspace_id, document_id)
        if row["state"] not in {"DRAFT", "REJECTED"}:
            raise HTTPException(status_code=409, detail="Only a draft or rejected document can be submitted for review.")
        document = json.loads(row["document_json"])
        errors = _validate_openvex(document)
        if errors:
            raise HTTPException(status_code=422, detail={"message": "OpenVEX validation failed.", "errors": errors})
        old_state = row["state"]
        con.execute("""
            INSERT INTO openvex_workflow(document_id, workspace_id, submitted_by,
                submitted_at, submitted_version, reviewed_by, reviewed_at,
                decision, rejection_reason, public_id, published_by, published_at,
                withdrawn_by, withdrawn_at)
            VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)
            ON CONFLICT(document_id) DO UPDATE SET
                submitted_by=excluded.submitted_by,
                submitted_at=excluded.submitted_at,
                submitted_version=excluded.submitted_version,
                reviewed_by=NULL, reviewed_at=NULL, decision=NULL,
                rejection_reason=NULL, public_id=NULL, published_by=NULL,
                published_at=NULL, withdrawn_by=NULL, withdrawn_at=NULL
        """, (document_id, workspace_id, actor, _now(), row["version"]))
        con.execute("UPDATE openvex_documents SET state='IN_REVIEW', updated_by=?, updated_at=? WHERE workspace_id=? AND document_id=?",
                    (actor, _now(), workspace_id, document_id))
        _event(con, workspace_id, document_id, actor, "SUBMITTED_FOR_REVIEW", old_state, "IN_REVIEW",
               f"Submitted version {row['version']} for review.")
    return {"document_id": document_id, "state": "IN_REVIEW", "submitted_version": row["version"]}


@router.post("/documents/{document_id}/approve")
def approve_document(document_id: str, user: dict = Depends(current_user)):
    workspace_id, actor = _workspace(user), _actor(user)
    if user.get("workspace_role") != "reviewer":
        raise HTTPException(status_code=403, detail="Only an invited workspace reviewer can make review decisions.")
    with _connection() as con:
        _ensure_workflow(con)
        row = _get_row(con, workspace_id, document_id)
        wf = con.execute("SELECT * FROM openvex_workflow WHERE workspace_id=? AND document_id=?",
                         (workspace_id, document_id)).fetchone()
        if row["state"] != "IN_REVIEW" or not wf:
            raise HTTPException(status_code=409, detail="Only a document currently in review can be approved.")
        if wf["submitted_by"] == actor:
            raise HTTPException(status_code=403, detail="The submitter cannot approve their own disclosure. A different workspace member must review it.")
        if int(wf["submitted_version"] or 0) != int(row["version"]):
            raise HTTPException(status_code=409, detail="The submitted revision changed. Return the document to draft and resubmit.")
        errors = _validate_openvex(json.loads(row["document_json"]))
        if errors:
            raise HTTPException(status_code=422, detail={"message": "OpenVEX validation failed.", "errors": errors})
        con.execute("""UPDATE openvex_workflow SET reviewed_by=?, reviewed_at=?, decision='APPROVED',
                       rejection_reason=NULL WHERE workspace_id=? AND document_id=?""",
                    (actor, _now(), workspace_id, document_id))
        con.execute("UPDATE openvex_documents SET state='APPROVED', updated_by=?, updated_at=? WHERE workspace_id=? AND document_id=?",
                    (actor, _now(), workspace_id, document_id))
        _event(con, workspace_id, document_id, actor, "APPROVED", "IN_REVIEW", "APPROVED",
               "Disclosure approved by an independent workspace reviewer.")
    return {"document_id": document_id, "state": "APPROVED"}


@router.post("/documents/{document_id}/reject")
def reject_document(document_id: str, body: ReviewDecision, user: dict = Depends(current_user)):
    workspace_id, actor = _workspace(user), _actor(user)
    if user.get("workspace_role") != "reviewer":
        raise HTTPException(status_code=403, detail="Only an invited workspace reviewer can make review decisions.")
    with _connection() as con:
        _ensure_workflow(con)
        row = _get_row(con, workspace_id, document_id)
        wf = con.execute("SELECT * FROM openvex_workflow WHERE workspace_id=? AND document_id=?",
                         (workspace_id, document_id)).fetchone()
        if row["state"] != "IN_REVIEW" or not wf:
            raise HTTPException(status_code=409, detail="Only a document currently in review can be rejected.")
        if wf["submitted_by"] == actor:
            raise HTTPException(status_code=403, detail="The submitter cannot reject their own submission as reviewer.")
        con.execute("""UPDATE openvex_workflow SET reviewed_by=?, reviewed_at=?, decision='REJECTED',
                       rejection_reason=? WHERE workspace_id=? AND document_id=?""",
                    (actor, _now(), body.reason.strip(), workspace_id, document_id))
        con.execute("UPDATE openvex_documents SET state='REJECTED', updated_by=?, updated_at=? WHERE workspace_id=? AND document_id=?",
                    (actor, _now(), workspace_id, document_id))
        _event(con, workspace_id, document_id, actor, "REJECTED", "IN_REVIEW", "REJECTED", body.reason)
    return {"document_id": document_id, "state": "REJECTED", "reason": body.reason.strip()}


@router.post("/documents/{document_id}/publish")
def publish_document(document_id: str, user: dict = Depends(current_user)):
    workspace_id, actor = _workspace(user), _actor(user)
    if not _is_workspace_owner(user, workspace_id):
        raise HTTPException(status_code=403, detail="Only the workspace owner can publish an approved disclosure.")
    with _connection() as con:
        _ensure_workflow(con)
        row = _get_row(con, workspace_id, document_id)
        wf = con.execute("SELECT * FROM openvex_workflow WHERE workspace_id=? AND document_id=?",
                         (workspace_id, document_id)).fetchone()
        if row["state"] != "APPROVED" or not wf or wf["decision"] != "APPROVED":
            raise HTTPException(status_code=409, detail="Only an independently approved document can be published.")
        if wf["submitted_version"] != row["version"]:
            raise HTTPException(status_code=409, detail="The approved revision does not match the current document version.")
        public_id = str(uuid.uuid4())
        now = _now()
        con.execute("""UPDATE openvex_workflow SET public_id=?, published_by=?, published_at=?
                       WHERE workspace_id=? AND document_id=?""",
                    (public_id, actor, now, workspace_id, document_id))
        con.execute("""UPDATE openvex_documents SET state='PUBLISHED', published_at=?,
                       updated_by=?, updated_at=? WHERE workspace_id=? AND document_id=?""",
                    (now, actor, now, workspace_id, document_id))
        _event(con, workspace_id, document_id, actor, "PUBLISHED", "APPROVED", "PUBLISHED",
               "Approved OpenVEX disclosure published.")
    return {"document_id": document_id, "state": "PUBLISHED", "public_id": public_id,
            "public_json_path": f"/arena/openvex/public/{public_id}.json"}


@router.post("/documents/{document_id}/withdraw")
def withdraw_document(document_id: str, user: dict = Depends(current_user)):
    workspace_id, actor = _workspace(user), _actor(user)
    if not _is_workspace_owner(user, workspace_id):
        raise HTTPException(status_code=403, detail="Only the workspace owner can withdraw a public disclosure.")
    with _connection() as con:
        _ensure_workflow(con)
        row = _get_row(con, workspace_id, document_id)
        wf = con.execute("SELECT * FROM openvex_workflow WHERE workspace_id=? AND document_id=?",
                         (workspace_id, document_id)).fetchone()
        if row["state"] != "PUBLISHED" or not wf or not wf["public_id"]:
            raise HTTPException(status_code=409, detail="Only a published disclosure can be withdrawn.")
        con.execute("UPDATE openvex_documents SET state='WITHDRAWN', updated_by=?, updated_at=? WHERE workspace_id=? AND document_id=?",
                    (actor, _now(), workspace_id, document_id))
        con.execute("UPDATE openvex_workflow SET withdrawn_by=?, withdrawn_at=? WHERE workspace_id=? AND document_id=?",
                    (actor, _now(), workspace_id, document_id))
        _event(con, workspace_id, document_id, actor, "WITHDRAWN", "PUBLISHED", "WITHDRAWN",
               "Public disclosure withdrawn by workspace owner.")
    return {"document_id": document_id, "state": "WITHDRAWN"}


@router.get("/documents/{document_id}/workflow")
def get_document_workflow(document_id: str, user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    with _connection() as con:
        _ensure_workflow(con)
        _get_row(con, workspace_id, document_id)
        wf = con.execute("SELECT * FROM openvex_workflow WHERE workspace_id=? AND document_id=?",
                         (workspace_id, document_id)).fetchone()
        events = con.execute("""SELECT event_id, actor_id, event_type, from_state, to_state, note, created_at
            FROM openvex_workflow_events WHERE workspace_id=? AND document_id=? ORDER BY created_at DESC""",
            (workspace_id, document_id)).fetchall()
    return {"workflow": dict(wf) if wf else None, "events": [dict(e) for e in events]}


@router.get("/public/{public_id}.json")
def get_public_openvex(public_id: str):
    """Public read-only endpoint. Never returns internal evidence or reviewer notes."""
    with _connection() as con:
        _ensure_workflow(con)
        row = con.execute("""
            SELECT d.title, d.document_json, d.version, d.published_at, w.public_id
            FROM openvex_documents d JOIN openvex_workflow w
              ON w.document_id=d.document_id AND w.workspace_id=d.workspace_id
            WHERE w.public_id=? AND d.state='PUBLISHED' AND w.decision='APPROVED'
        """, (public_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Published OpenVEX disclosure was not found.")
    document = json.loads(row["document_json"])
    errors = _validate_openvex(document)
    if errors:
        raise HTTPException(status_code=503, detail="Published disclosure is temporarily unavailable.")
    return JSONResponse(document, headers={"Cache-Control": "public, max-age=60"})


@router.get("/public/{public_id}")
def get_public_disclosure(public_id: str):
    """Small public metadata envelope; OpenVEX JSON is available at the .json URL."""
    with _connection() as con:
        _ensure_workflow(con)
        row = con.execute("""
            SELECT d.title, d.version, d.published_at, w.public_id
            FROM openvex_documents d JOIN openvex_workflow w
              ON w.document_id=d.document_id AND w.workspace_id=d.workspace_id
            WHERE w.public_id=? AND d.state='PUBLISHED' AND w.decision='APPROVED'
        """, (public_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Published OpenVEX disclosure was not found.")
    return {"title": row["title"], "version": row["version"],
            "published_at": row["published_at"],
            "openvex_json": f"/arena/openvex/public/{public_id}.json"}
