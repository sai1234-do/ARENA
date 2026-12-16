"""Workspace-scoped ARENA Trust Center configuration and public disclosure API."""
from __future__ import annotations

import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator, model_validator

from auth_routes import current_user
from openvex_intelligence import _connection, _workspace, _actor, _now, _validate_openvex
from openvex_workflow import _ensure_workflow

router = APIRouter(prefix="/arena/trust-center", tags=["Trust Center"])
SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,46}[a-z0-9])?$")
RESERVED_SLUGS = {"api", "admin", "public", "docs", "openapi", "health", "arena", "trust-center"}


def _ensure_tables(con: sqlite3.Connection) -> None:
    con.execute("""
        CREATE TABLE IF NOT EXISTS trust_center_settings (
            workspace_id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            logo_url TEXT,
            website_url TEXT,
            contact_email TEXT,
            accent_color TEXT NOT NULL DEFAULT '#7c8cff',
            enabled INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            updated_by TEXT NOT NULL
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS trust_center_events (
            event_id TEXT PRIMARY KEY,
            workspace_id TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            details TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )
    """)
    con.execute("CREATE INDEX IF NOT EXISTS idx_trust_center_events ON trust_center_events(workspace_id, created_at DESC)")


def _owner(user: dict) -> None:
    if user.get("workspace_role", "owner") != "owner":
        raise HTTPException(status_code=403, detail="Only the workspace owner can manage Trust Center settings.")


def _clean_url(value: str | None, field: str) -> str | None:
    if value is None or not value.strip():
        return None
    value = value.strip()
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError(f"{field} must be a valid HTTPS URL.")
    return value


class TrustCenterUpdate(BaseModel):
    slug: str = Field(min_length=3, max_length=48)
    display_name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=1000)
    logo_url: str | None = Field(default=None, max_length=2048)
    website_url: str | None = Field(default=None, max_length=2048)
    contact_email: str | None = Field(default=None, max_length=254)
    accent_color: str = Field(default="#7c8cff", pattern=r"^#[0-9a-fA-F]{6}$")
    enabled: bool = False

    @field_validator("slug")
    @classmethod
    def valid_slug(cls, value: str) -> str:
        value = value.strip().lower()
        if not SLUG_RE.fullmatch(value) or value in RESERVED_SLUGS:
            raise ValueError("Use 3–48 lowercase letters, numbers or hyphens. This slug is reserved or invalid.")
        return value

    @field_validator("display_name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        return value.strip()

    @field_validator("description")
    @classmethod
    def clean_description(cls, value: str) -> str:
        return value.strip()

    @field_validator("contact_email")
    @classmethod
    def clean_email(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        value = value.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("Enter a valid contact email address.")
        return value

    @model_validator(mode="after")
    def validate_urls(self):
        self.logo_url = _clean_url(self.logo_url, "Logo URL")
        self.website_url = _clean_url(self.website_url, "Website URL")
        return self


def _settings_payload(row):
    if not row:
        return None
    data = dict(row)
    data["enabled"] = bool(data["enabled"])
    return data


def _record_event(con, workspace_id, actor_id, event_type, details=""):
    con.execute(
        "INSERT INTO trust_center_events(event_id, workspace_id, actor_id, event_type, details, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), workspace_id, actor_id, event_type, details[:1000], _now()),
    )


@router.get("/settings")
def get_settings(user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    with _connection() as con:
        _ensure_tables(con)
        _ensure_workflow(con)
        row = con.execute("SELECT * FROM trust_center_settings WHERE workspace_id=?", (workspace_id,)).fetchone()
    return {"settings": _settings_payload(row), "workspace_role": user.get("workspace_role", "owner")}


@router.put("/settings")
def update_settings(body: TrustCenterUpdate, user: dict = Depends(current_user)):
    _owner(user)
    workspace_id, actor = _workspace(user), _actor(user)
    with _connection() as con:
        _ensure_tables(con)
        _ensure_workflow(con)
        conflict = con.execute(
            "SELECT workspace_id FROM trust_center_settings WHERE slug=? AND workspace_id<>?",
            (body.slug, workspace_id),
        ).fetchone()
        if conflict:
            raise HTTPException(status_code=409, detail="That Trust Center URL is already in use. Choose another slug.")
        existing = con.execute("SELECT * FROM trust_center_settings WHERE workspace_id=?", (workspace_id,)).fetchone()
        now = _now()
        con.execute("""
            INSERT INTO trust_center_settings
            (workspace_id, slug, display_name, description, logo_url, website_url,
             contact_email, accent_color, enabled, created_at, updated_at, updated_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(workspace_id) DO UPDATE SET
                slug=excluded.slug, display_name=excluded.display_name,
                description=excluded.description, logo_url=excluded.logo_url,
                website_url=excluded.website_url, contact_email=excluded.contact_email,
                accent_color=excluded.accent_color, enabled=excluded.enabled,
                updated_at=excluded.updated_at, updated_by=excluded.updated_by
        """, (workspace_id, body.slug, body.display_name, body.description, body.logo_url,
              body.website_url, body.contact_email, body.accent_color, int(body.enabled),
              existing["created_at"] if existing else now, now, actor))
        _record_event(con, workspace_id, actor, "SETTINGS_UPDATED",
                      f"slug={body.slug}; enabled={int(body.enabled)}")
        row = con.execute("SELECT * FROM trust_center_settings WHERE workspace_id=?", (workspace_id,)).fetchone()
    return {"settings": _settings_payload(row)}


@router.get("/overview")
def get_overview(user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    with _connection() as con:
        _ensure_tables(con)
        _ensure_workflow(con)
        settings = con.execute("SELECT * FROM trust_center_settings WHERE workspace_id=?", (workspace_id,)).fetchone()
        published = con.execute("""
            SELECT d.document_id, d.title, d.version, d.published_at, w.public_id
            FROM openvex_documents d JOIN openvex_workflow w
              ON w.document_id=d.document_id AND w.workspace_id=d.workspace_id
            WHERE d.workspace_id=? AND d.state='PUBLISHED' AND w.decision='APPROVED'
            ORDER BY d.published_at DESC
        """, (workspace_id,)).fetchall()
        counts = con.execute("""
            SELECT state, COUNT(*) AS count FROM openvex_documents
            WHERE workspace_id=? GROUP BY state
        """, (workspace_id,)).fetchall()
        events = con.execute("""
            SELECT event_id, event_type, details, created_at
            FROM trust_center_events WHERE workspace_id=?
            ORDER BY created_at DESC LIMIT 20
        """, (workspace_id,)).fetchall()
    return {
        "settings": _settings_payload(settings),
        "published_documents": [dict(row) for row in published],
        "document_states": {row["state"]: row["count"] for row in counts},
        "events": [dict(row) for row in events],
        "workspace_role": user.get("workspace_role", "owner"),
    }


@router.get("/public/{slug}")
def get_public_trust_center(slug: str):
    slug = slug.strip().lower()
    with _connection() as con:
        _ensure_tables(con)
        _ensure_workflow(con)
        settings = con.execute(
            "SELECT slug, display_name, description, logo_url, website_url, contact_email, accent_color "
            "FROM trust_center_settings WHERE slug=? AND enabled=1",
            (slug,),
        ).fetchone()
        if not settings:
            raise HTTPException(status_code=404, detail="This Trust Center is unavailable.")
        documents = con.execute("""
            SELECT d.title, d.version, d.published_at, w.public_id
            FROM openvex_documents d JOIN openvex_workflow w
              ON w.document_id=d.document_id AND w.workspace_id=d.workspace_id
            WHERE d.workspace_id=(SELECT workspace_id FROM trust_center_settings WHERE slug=?)
              AND d.state='PUBLISHED' AND w.decision='APPROVED'
            ORDER BY d.published_at DESC
        """, (slug,)).fetchall()
    return {
        "trust_center": dict(settings),
        "documents": [{
            "title": row["title"], "version": row["version"],
            "published_at": row["published_at"],
            "openvex_json": f"/arena/trust-center/public/{slug}/documents/{row['public_id']}.json",
        } for row in documents],
    }


@router.get("/public/{slug}/documents/{public_id}.json")
def get_public_trust_center_document(slug: str, public_id: str):
    with _connection() as con:
        _ensure_tables(con)
        _ensure_workflow(con)
        row = con.execute("""
            SELECT d.document_json
            FROM trust_center_settings t
            JOIN openvex_documents d ON d.workspace_id=t.workspace_id
            JOIN openvex_workflow w ON w.document_id=d.document_id AND w.workspace_id=d.workspace_id
            WHERE t.slug=? AND t.enabled=1 AND w.public_id=?
              AND d.state='PUBLISHED' AND w.decision='APPROVED'
        """, (slug.strip().lower(), public_id)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Published disclosure was not found.")
    import json
    document = json.loads(row["document_json"])
    if _validate_openvex(document):
        raise HTTPException(status_code=503, detail="Published disclosure is temporarily unavailable.")
    return JSONResponse(document, headers={"Cache-Control": "public, max-age=60"})


@router.get("/events")
def get_events(user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    with _connection() as con:
        _ensure_tables(con)
        _ensure_workflow(con)
        rows = con.execute("""
            SELECT event_id, actor_id, event_type, details, created_at
            FROM trust_center_events WHERE workspace_id=?
            ORDER BY created_at DESC LIMIT 100
        """, (workspace_id,)).fetchall()
    return {"events": [dict(row) for row in rows]}
