"""Workspace-scoped OpenVEX document management for ARENA.

OpenVEX serialization follows the published v0.2.0 document shape. ARENA's
workflow metadata is stored separately and is never written into OpenVEX JSON.
"""
from __future__ import annotations

import json
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from auth_routes import current_user

router = APIRouter(prefix="/arena/openvex", tags=["OpenVEX"])
DB_PATH = Path(__file__).resolve().parent / "workspace" / "openvex_intelligence.sqlite3"
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
OPENVEX_TOOLING = "ARENA OpenVEX Manager"
STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}
JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}
DOC_STATES = {"DRAFT", "IN_REVIEW", "APPROVED", "PUBLISHED", "REJECTED", "WITHDRAWN"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=20)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript("""
        CREATE TABLE IF NOT EXISTS openvex_documents (
            document_id TEXT PRIMARY KEY,
            workspace_id TEXT NOT NULL,
            title TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'DRAFT',
            document_json TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 1,
            created_by TEXT NOT NULL,
            updated_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            published_at TEXT,
            UNIQUE(workspace_id, document_id)
        );
        CREATE INDEX IF NOT EXISTS idx_openvex_workspace_updated
            ON openvex_documents(workspace_id, updated_at DESC);
        CREATE TABLE IF NOT EXISTS openvex_revisions (
            revision_id TEXT PRIMARY KEY,
            document_id TEXT NOT NULL,
            workspace_id TEXT NOT NULL,
            version INTEGER NOT NULL,
            document_json TEXT NOT NULL,
            changed_by TEXT NOT NULL,
            change_note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            UNIQUE(document_id, version),
            FOREIGN KEY(document_id) REFERENCES openvex_documents(document_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_openvex_revisions_document
            ON openvex_revisions(workspace_id, document_id, version DESC);
    """)
    con.commit()
    return con


class Product(BaseModel):
    model_config = ConfigDict(extra="forbid")
    at_id: str = Field(alias="@id", min_length=1, max_length=2048)

    @field_validator("at_id")
    @classmethod
    def valid_product_iri(cls, value: str) -> str:
        value = value.strip()
        if not (value.startswith("pkg:") or re.match(r"^https?://", value, re.I)):
            raise ValueError("Product @id must be a Package URL (pkg:) or an HTTP(S) IRI.")
        return value


class Vulnerability(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=240)
    description: str | None = Field(default=None, max_length=4000)
    aliases: list[str] = Field(default_factory=list, max_length=30)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        return value.strip()


class StatementInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vulnerability: Vulnerability
    products: list[Product] = Field(min_length=1, max_length=100)
    status: Literal["not_affected", "affected", "fixed", "under_investigation"]
    justification: Literal[
        "component_not_present", "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    ] | None = None
    impact_statement: str | None = Field(default=None, max_length=4000)
    action_statement: str | None = Field(default=None, max_length=4000)
    status_notes: str | None = Field(default=None, max_length=4000)
    supplier: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def enforce_status_requirements(self):
        if self.status == "not_affected" and not (self.justification or (self.impact_statement and self.impact_statement.strip())):
            raise ValueError("not_affected requires a recognised justification or an impact statement.")
        if self.status == "affected" and not (self.action_statement and self.action_statement.strip()):
            raise ValueError("affected requires an action_statement describing remediation or mitigation.")
        return self


class DocumentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=2, max_length=160)
    role: str = Field(default="Document Creator", min_length=2, max_length=120)
    statements: list[StatementInput] = Field(min_length=1, max_length=500)
    change_note: str = Field(default="Initial draft", max_length=500)

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str) -> str:
        return value.strip()


class DocumentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=2, max_length=160)
    role: str = Field(default="Document Creator", min_length=2, max_length=120)
    statements: list[StatementInput] = Field(min_length=1, max_length=500)
    change_note: str = Field(default="Updated draft", max_length=500)

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str) -> str:
        return value.strip()


@contextmanager
def _connection():
    con = _db()
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def _workspace(user: dict) -> str:
    workspace_id = str(user.get("workspace_id") or "").strip()
    if not workspace_id:
        raise HTTPException(status_code=403, detail="Your account has no active workspace.")
    return workspace_id


def _actor(user: dict) -> str:
    return str(user.get("user_id") or "")


def _require_document_editor(user: dict) -> None:
    if user.get("workspace_role", "owner") == "reviewer":
        raise HTTPException(status_code=403, detail="Reviewer accounts have read-only access to OpenVEX drafts.")


def _document_payload(document_id: str, author: str, role: str, version: int, statements: list[dict]) -> dict:
    timestamp = _now()
    return {
        "@context": OPENVEX_CONTEXT,
        "@id": f"urn:uuid:{document_id}",
        "author": author,
        "role": role,
        "timestamp": timestamp,
        "last_updated": timestamp,
        "version": version,
        "tooling": OPENVEX_TOOLING,
        "statements": statements,
    }


def _normalise_statements(statements: list[StatementInput]) -> list[dict]:
    output = []
    for statement in statements:
        item = statement.model_dump(exclude_none=True, by_alias=True)
        output.append(item)
    return output


def _validate_openvex(document: dict) -> list[str]:
    """Validate the OpenVEX v0.2.0 required shape and conditional constraints."""
    errors: list[str] = []
    required = {"@context", "@id", "author", "timestamp", "version", "statements"}
    missing = sorted(required - set(document))
    if missing:
        errors.append("Missing required document fields: " + ", ".join(missing))
    if document.get("@context") != OPENVEX_CONTEXT:
        errors.append(f"@context must be {OPENVEX_CONTEXT}.")
    if not isinstance(document.get("@id"), str) or not re.match(r"^(https?://|urn:uuid:)", document.get("@id", ""), re.I):
        errors.append("@id must be an HTTPS IRI.")
    if not isinstance(document.get("author"), str) or not document.get("author", "").strip():
        errors.append("author must be a non-empty string.")
    try:
        datetime.fromisoformat(str(document.get("timestamp", "")).replace("Z", "+00:00"))
    except ValueError:
        errors.append("timestamp must be an ISO 8601 date-time.")
    if not isinstance(document.get("version"), int) or document.get("version", 0) < 1:
        errors.append("version must be an integer greater than or equal to 1.")
    statements = document.get("statements")
    if not isinstance(statements, list) or not statements:
        errors.append("statements must contain at least one statement.")
        return errors
    for index, statement in enumerate(statements):
        prefix = f"Statement {index + 1}: "
        if not isinstance(statement, dict):
            errors.append(prefix + "must be an object.")
            continue
        if not isinstance(statement.get("vulnerability"), dict) or not str(statement["vulnerability"].get("name", "")).strip():
            errors.append(prefix + "vulnerability.name is required.")
        if statement.get("status") not in STATUSES:
            errors.append(prefix + "status is not a valid OpenVEX status.")
        products = statement.get("products")
        if not isinstance(products, list) or not products:
            errors.append(prefix + "at least one product is required for a complete statement.")
        else:
            for product in products:
                if not isinstance(product, dict) or not (product.get("@id") or product.get("identifiers")):
                    errors.append(prefix + "each product must include @id or identifiers.")
                    break
        if statement.get("status") == "not_affected" and not (statement.get("justification") in JUSTIFICATIONS or str(statement.get("impact_statement", "")).strip()):
            errors.append(prefix + "not_affected requires justification or impact_statement.")
        if statement.get("status") == "affected" and not str(statement.get("action_statement", "")).strip():
            errors.append(prefix + "affected requires action_statement.")
    return errors


def _row_to_summary(row: sqlite3.Row) -> dict:
    data = json.loads(row["document_json"])
    statuses: dict[str, int] = {status: 0 for status in STATUSES}
    for statement in data.get("statements", []):
        status = statement.get("status")
        if status in statuses:
            statuses[status] += 1
    return {
        "document_id": row["document_id"], "title": row["title"], "state": row["state"],
        "version": row["version"], "statement_count": len(data.get("statements", [])),
        "status_counts": statuses, "author": data.get("author", ""),
        "created_at": row["created_at"], "updated_at": row["updated_at"],
        "published_at": row["published_at"],
    }


def _get_row(con: sqlite3.Connection, workspace_id: str, document_id: str) -> sqlite3.Row:
    row = con.execute(
        "SELECT * FROM openvex_documents WHERE workspace_id=? AND document_id=?",
        (workspace_id, document_id),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="OpenVEX document was not found in this workspace.")
    return row


def _record_revision(con: sqlite3.Connection, document_id: str, workspace_id: str, version: int,
                     document: dict, actor: str, note: str) -> None:
    con.execute("""INSERT INTO openvex_revisions
        (revision_id, document_id, workspace_id, version, document_json, changed_by, change_note, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (str(uuid.uuid4()), document_id, workspace_id, version,
         json.dumps(document, ensure_ascii=False, separators=(",", ":")), actor, note.strip(), _now()))


@router.get("/summary")
def summary(user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    with _connection() as con:
        rows = con.execute("SELECT * FROM openvex_documents WHERE workspace_id=? ORDER BY updated_at DESC", (workspace_id,)).fetchall()
    counts = {state: 0 for state in DOC_STATES}
    for row in rows:
        counts[row["state"]] = counts.get(row["state"], 0) + 1
    return {"total_documents": len(rows), "states": counts,
            "total_statements": sum(len(json.loads(r["document_json"]).get("statements", [])) for r in rows),
            "documents": [_row_to_summary(row) for row in rows[:8]]}


@router.get("/documents")
def list_documents(user: dict = Depends(current_user), state: str | None = None):
    workspace_id = _workspace(user)
    with _connection() as con:
        if state:
            if state not in DOC_STATES:
                raise HTTPException(status_code=422, detail="Invalid document state.")
            rows = con.execute("SELECT * FROM openvex_documents WHERE workspace_id=? AND state=? ORDER BY updated_at DESC", (workspace_id, state)).fetchall()
        else:
            rows = con.execute("SELECT * FROM openvex_documents WHERE workspace_id=? ORDER BY updated_at DESC", (workspace_id,)).fetchall()
    return {"documents": [_row_to_summary(row) for row in rows]}


@router.post("/documents", status_code=201)
def create_document(body: DocumentCreate, user: dict = Depends(current_user)):
    _require_document_editor(user)
    workspace_id, actor = _workspace(user), _actor(user)
    document_id = str(uuid.uuid4())
    author = str(user.get("email") or user.get("full_name") or "ARENA workspace author")
    document = _document_payload(document_id, author, body.role.strip(), 1, _normalise_statements(body.statements))
    errors = _validate_openvex(document)
    if errors:
        raise HTTPException(status_code=422, detail={"message": "OpenVEX validation failed.", "errors": errors})
    now = _now()
    with _connection() as con:
        con.execute("""INSERT INTO openvex_documents
            (document_id, workspace_id, title, state, document_json, version, created_by, updated_by, created_at, updated_at)
            VALUES (?, ?, ?, 'DRAFT', ?, 1, ?, ?, ?, ?)""",
            (document_id, workspace_id, body.title, json.dumps(document, ensure_ascii=False), actor, actor, now, now))
        _record_revision(con, document_id, workspace_id, 1, document, actor, body.change_note or "Initial draft")
    return {"document": {"document_id": document_id, "title": body.title, "state": "DRAFT", "version": 1, "openvex": document}, "validation": {"valid": True, "errors": []}}


@router.get("/documents/{document_id}")
def get_document(document_id: str, user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    with _connection() as con:
        row = _get_row(con, workspace_id, document_id)
        revisions = con.execute("SELECT version, changed_by, change_note, created_at FROM openvex_revisions WHERE workspace_id=? AND document_id=? ORDER BY version DESC", (workspace_id, document_id)).fetchall()
    return {"document": _row_to_summary(row) | {"openvex": json.loads(row["document_json"])},
            "revisions": [dict(r) for r in revisions]}


@router.put("/documents/{document_id}")
def update_document(document_id: str, body: DocumentUpdate, user: dict = Depends(current_user)):
    _require_document_editor(user)
    workspace_id, actor = _workspace(user), _actor(user)
    with _connection() as con:
        row = _get_row(con, workspace_id, document_id)
        if row["state"] not in {"DRAFT", "REJECTED"}:
            raise HTTPException(status_code=409, detail="Only draft or rejected documents can be edited. Return the document to draft before editing.")
        version = int(row["version"]) + 1
        old_doc = json.loads(row["document_json"])
        document = _document_payload(document_id, old_doc.get("author", ""), body.role.strip(), version, _normalise_statements(body.statements))
        errors = _validate_openvex(document)
        if errors:
            raise HTTPException(status_code=422, detail={"message": "OpenVEX validation failed.", "errors": errors})
        now = _now()
        con.execute("UPDATE openvex_documents SET title=?, document_json=?, version=?, state='DRAFT', updated_by=?, updated_at=? WHERE workspace_id=? AND document_id=?",
                    (body.title, json.dumps(document, ensure_ascii=False), version, actor, now, workspace_id, document_id))
        _record_revision(con, document_id, workspace_id, version, document, actor, body.change_note or "Updated draft")
    return {"document": {"document_id": document_id, "title": body.title, "state": "DRAFT", "version": version, "openvex": document}, "validation": {"valid": True, "errors": []}}


@router.post("/documents/{document_id}/validate")
def validate_document(document_id: str, user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    with _connection() as con:
        row = _get_row(con, workspace_id, document_id)
    document = json.loads(row["document_json"])
    errors = _validate_openvex(document)
    return {"valid": not errors, "errors": errors, "specification": "OpenVEX v0.2.0"}


@router.get("/documents/{document_id}/export")
def export_document(document_id: str, user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    with _connection() as con:
        row = _get_row(con, workspace_id, document_id)
    if row["state"] not in {"APPROVED", "PUBLISHED", "DRAFT", "IN_REVIEW", "REJECTED", "WITHDRAWN"}:
        raise HTTPException(status_code=409, detail="Document cannot be exported in its current state.")
    document = json.loads(row["document_json"])
    errors = _validate_openvex(document)
    if errors:
        raise HTTPException(status_code=422, detail={"message": "OpenVEX validation failed.", "errors": errors})
    filename = re.sub(r"[^A-Za-z0-9._-]+", "-", row["title"]).strip("-._") or "openvex"
    return JSONResponse(document, headers={"Content-Disposition": f'attachment; filename="{filename}.openvex.json"'})


@router.post("/documents/{document_id}/duplicate", status_code=201)
def duplicate_document(document_id: str, user: dict = Depends(current_user)):
    _require_document_editor(user)
    workspace_id, actor = _workspace(user), _actor(user)
    with _connection() as con:
        row = _get_row(con, workspace_id, document_id)
        original = json.loads(row["document_json"])
        new_id = str(uuid.uuid4())
        now = _now()
        clone = dict(original)
        clone.update({"@id": f"urn:uuid:{new_id}", "timestamp": now, "last_updated": now, "version": 1})
        title = f"{row['title']} (copy)"[:160]
        con.execute("""INSERT INTO openvex_documents
            (document_id, workspace_id, title, state, document_json, version, created_by, updated_by, created_at, updated_at)
            VALUES (?, ?, ?, 'DRAFT', ?, 1, ?, ?, ?, ?)""",
            (new_id, workspace_id, title, json.dumps(clone, ensure_ascii=False), actor, actor, now, now))
        _record_revision(con, new_id, workspace_id, 1, clone, actor, "Duplicated from " + document_id)
    return {"document_id": new_id, "title": title, "state": "DRAFT", "version": 1}


@router.get("/documents/{document_id}/revisions")
def document_revisions(document_id: str, user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    with _connection() as con:
        _get_row(con, workspace_id, document_id)
        rows = con.execute("SELECT revision_id, version, changed_by, change_note, created_at FROM openvex_revisions WHERE workspace_id=? AND document_id=? ORDER BY version DESC", (workspace_id, document_id)).fetchall()
    return {"revisions": [dict(r) for r in rows]}
