from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from typing import Any

from .config import GITHUB_DB_PATH


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def db_connect() -> sqlite3.Connection:
    conn = sqlite3.connect(GITHUB_DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS github_sessions (
            session_id_hash TEXT PRIMARY KEY,
            github_user_id INTEGER NOT NULL,
            login TEXT NOT NULL,
            avatar_url TEXT,
            encrypted_access_token TEXT NOT NULL,
            encrypted_refresh_token TEXT,
            access_expires_at REAL,
            refresh_expires_at REAL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS github_oauth_states (
            state_hash TEXT PRIMARY KEY,
            encrypted_code_verifier TEXT NOT NULL,
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS github_assessment_sources (
            assessment_id TEXT PRIMARY KEY,
            center TEXT NOT NULL,
            owner TEXT NOT NULL,
            repo TEXT NOT NULL,
            repo_id INTEGER,
            branch TEXT NOT NULL,
            commit_sha TEXT NOT NULL,
            repo_url TEXT NOT NULL,
            github_login TEXT NOT NULL,
            github_user_id INTEGER,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS github_commit_operations (
            proposal_id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL,
            status TEXT NOT NULL,
            branch_name TEXT,
            commit_sha TEXT,
            commit_url TEXT,
            error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
    """)
    conn.commit()
    return conn


def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def save_oauth_state(state: str, encrypted_verifier: str, now: float, expires_at: float) -> None:
    conn = db_connect()
    try:
        conn.execute("DELETE FROM github_oauth_states WHERE expires_at < ?", (now,))
        conn.execute(
            "INSERT INTO github_oauth_states(state_hash, encrypted_code_verifier, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (hash_secret(state), encrypted_verifier, now, expires_at),
        )
        conn.commit()
    finally:
        conn.close()


def consume_oauth_state(state: str, now: float) -> str | None:
    conn = db_connect()
    try:
        row = conn.execute(
            "SELECT encrypted_code_verifier, expires_at FROM github_oauth_states WHERE state_hash=?",
            (hash_secret(state),),
        ).fetchone()
        conn.execute("DELETE FROM github_oauth_states WHERE state_hash=?", (hash_secret(state),))
        conn.commit()
        if not row or float(row["expires_at"]) < now:
            return None
        return str(row["encrypted_code_verifier"])
    finally:
        conn.close()


def save_session(session_id: str, user: dict[str, Any], encrypted_access_token: str,
                 encrypted_refresh_token: str | None, access_expires_at: float | None,
                 refresh_expires_at: float | None) -> None:
    now = utc_now()
    conn = db_connect()
    try:
        conn.execute("""
            INSERT INTO github_sessions(
                session_id_hash, github_user_id, login, avatar_url,
                encrypted_access_token, encrypted_refresh_token,
                access_expires_at, refresh_expires_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id_hash) DO UPDATE SET
                github_user_id=excluded.github_user_id,
                login=excluded.login,
                avatar_url=excluded.avatar_url,
                encrypted_access_token=excluded.encrypted_access_token,
                encrypted_refresh_token=excluded.encrypted_refresh_token,
                access_expires_at=excluded.access_expires_at,
                refresh_expires_at=excluded.refresh_expires_at,
                updated_at=excluded.updated_at
        """, (
            hash_secret(session_id), int(user["id"]), str(user["login"]), user.get("avatar_url"),
            encrypted_access_token, encrypted_refresh_token, access_expires_at,
            refresh_expires_at, now, now,
        ))
        conn.commit()
    finally:
        conn.close()


def get_session(session_id: str) -> dict[str, Any] | None:
    conn = db_connect()
    try:
        row = conn.execute(
            "SELECT * FROM github_sessions WHERE session_id_hash=?",
            (hash_secret(session_id),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def update_session_tokens(session_id: str, encrypted_access_token: str,
                          encrypted_refresh_token: str | None,
                          access_expires_at: float | None,
                          refresh_expires_at: float | None) -> None:
    conn = db_connect()
    try:
        conn.execute("""
            UPDATE github_sessions SET encrypted_access_token=?, encrypted_refresh_token=?,
                access_expires_at=?, refresh_expires_at=?, updated_at=?
            WHERE session_id_hash=?
        """, (encrypted_access_token, encrypted_refresh_token, access_expires_at,
              refresh_expires_at, utc_now(), hash_secret(session_id)))
        conn.commit()
    finally:
        conn.close()


def delete_session(session_id: str) -> None:
    conn = db_connect()
    try:
        conn.execute("DELETE FROM github_sessions WHERE session_id_hash=?", (hash_secret(session_id),))
        conn.commit()
    finally:
        conn.close()


def save_assessment_source(assessment_id: str, center: str, owner: str, repo: str,
                           repo_id: int | None, branch: str, commit_sha: str,
                           repo_url: str, github_login: str, github_user_id: int | None = None) -> None:
    conn = db_connect()
    try:
        conn.execute("""
            INSERT OR REPLACE INTO github_assessment_sources(
                assessment_id, center, owner, repo, repo_id, branch, commit_sha,
                repo_url, github_login, github_user_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (assessment_id, center, owner, repo, repo_id, branch, commit_sha,
              repo_url, github_login, github_user_id, utc_now()))
        conn.commit()
    finally:
        conn.close()


def get_assessment_source(assessment_id: str) -> dict[str, Any] | None:
    conn = db_connect()
    try:
        row = conn.execute(
            "SELECT * FROM github_assessment_sources WHERE assessment_id=?",
            (assessment_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def start_commit_operation(proposal_id: str, assessment_id: str) -> tuple[str, dict[str, Any] | None]:
    conn = db_connect()
    try:
        row = conn.execute(
            "SELECT * FROM github_commit_operations WHERE proposal_id=?",
            (proposal_id,),
        ).fetchone()
        if row:
            existing = dict(row)
            if existing["status"] == "COMMITTED":
                return "COMMITTED", existing
            if existing["status"] in {"IN_PROGRESS", "NEEDS_RECONCILIATION"}:
                return existing["status"], existing
            conn.execute(
                "UPDATE github_commit_operations SET status='IN_PROGRESS', branch_name=NULL, commit_sha=NULL, commit_url=NULL, error=NULL, updated_at=? WHERE proposal_id=?",
                (utc_now(), proposal_id),
            )
        else:
            conn.execute("""
                INSERT INTO github_commit_operations(
                    proposal_id, assessment_id, status, created_at, updated_at
                ) VALUES (?, ?, 'IN_PROGRESS', ?, ?)
            """, (proposal_id, assessment_id, utc_now(), utc_now()))
        conn.commit()
        return "STARTED", None
    finally:
        conn.close()


def get_commit_operation(proposal_id: str, assessment_id: str) -> dict[str, Any] | None:
    conn = db_connect()
    try:
        row = conn.execute(
            "SELECT * FROM github_commit_operations WHERE proposal_id=? AND assessment_id=?",
            (proposal_id, assessment_id),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def reset_commit_operation_after_inspection(proposal_id: str, assessment_id: str) -> bool:
    conn = db_connect()
    try:
        row = conn.execute(
            "SELECT status FROM github_commit_operations WHERE proposal_id=? AND assessment_id=?",
            (proposal_id, assessment_id),
        ).fetchone()
        if not row or row["status"] != "NEEDS_RECONCILIATION":
            return False
        conn.execute(
            "UPDATE github_commit_operations SET status='FAILED', branch_name=NULL, commit_sha=NULL, commit_url=NULL, error='User explicitly confirmed that the repository branch was inspected and no commit was found; retry permitted.', updated_at=? WHERE proposal_id=? AND assessment_id=?",
            (utc_now(), proposal_id, assessment_id),
        )
        conn.commit()
        return True
    finally:
        conn.close()


def finish_commit_operation(proposal_id: str, status: str, branch_name: str | None = None,
                            commit_sha: str | None = None, commit_url: str | None = None,
                            error: str | None = None) -> None:
    conn = db_connect()
    try:
        conn.execute("""
            UPDATE github_commit_operations SET status=?, branch_name=?, commit_sha=?,
                commit_url=?, error=?, updated_at=? WHERE proposal_id=?
        """, (status, branch_name, commit_sha, commit_url, error, utc_now(), proposal_id))
        conn.commit()
    finally:
        conn.close()
