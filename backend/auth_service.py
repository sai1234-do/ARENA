"""Local ARENA account authentication: SQLite, PBKDF2 and HS256 JWTs."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
import uuid
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
WORKSPACE_DIR = BACKEND_DIR / "workspace"
WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)
DATABASE_PATH = WORKSPACE_DIR / "arena_accounts.sqlite3"
SECRET_PATH = WORKSPACE_DIR / ".arena_auth_secret"
PBKDF2_ITERATIONS = 310_000
TOKEN_TTL_SECONDS = 60 * 60 * 8


def _secret() -> bytes:
    configured = os.getenv("ARENA_AUTH_SECRET", "").strip()
    if configured:
        return configured.encode("utf-8")
    try:
        if SECRET_PATH.exists():
            value = SECRET_PATH.read_bytes()
            if len(value) >= 32:
                return value
        value = secrets.token_bytes(48)
        descriptor = os.open(str(SECRET_PATH), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(value)
        return value
    except FileExistsError:
        value = SECRET_PATH.read_bytes()
        if len(value) >= 32:
            return value
        raise RuntimeError("ARENA authentication secret file is invalid.")


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DATABASE_PATH, timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def initialize_auth_store() -> None:
    with _connect() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS arena_users (
                user_id TEXT PRIMARY KEY,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                password_iterations INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS arena_workspaces (
                workspace_id TEXT PRIMARY KEY,
                owner_user_id TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(owner_user_id) REFERENCES arena_users(user_id) ON DELETE CASCADE
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS arena_workspace_members (
                workspace_id TEXT NOT NULL,
                user_id TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL DEFAULT 'owner',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(workspace_id, user_id),
                FOREIGN KEY(workspace_id) REFERENCES arena_workspaces(workspace_id) ON DELETE CASCADE,
                FOREIGN KEY(user_id) REFERENCES arena_users(user_id) ON DELETE CASCADE
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS arena_workspace_invitations (
                invitation_id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                email TEXT NOT NULL COLLATE NOCASE,
                role TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at INTEGER NOT NULL,
                used_at INTEGER,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(workspace_id) REFERENCES arena_workspaces(workspace_id) ON DELETE CASCADE
            )
        """)
        connection.execute("""
            INSERT OR IGNORE INTO arena_workspace_members(workspace_id, user_id, role)
            SELECT workspace_id, owner_user_id, 'owner' FROM arena_workspaces
        """)


def _hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return base64.b64encode(digest).decode("ascii"), base64.b64encode(salt).decode("ascii")


def _verify_password(password: str, encoded_hash: str, encoded_salt: str, iterations: int) -> bool:
    try:
        salt = base64.b64decode(encoded_salt, validate=True)
        expected = base64.b64decode(encoded_hash, validate=True)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _issue_token(user_id: str) -> str:
    now = int(time.time())
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64(json.dumps({"sub": user_id, "iat": now, "exp": now + TOKEN_TTL_SECONDS}, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode("ascii")
    signature = hmac.new(_secret(), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64(signature)}"


def verify_token(token: str) -> dict | None:
    try:
        header_part, payload_part, signature_part = token.split(".")
        signing_input = f"{header_part}.{payload_part}".encode("ascii")
        expected = hmac.new(_secret(), signing_input, hashlib.sha256).digest()
        supplied = base64.urlsafe_b64decode(signature_part + "=" * (-len(signature_part) % 4))
        if not hmac.compare_digest(expected, supplied):
            return None
        header = json.loads(base64.urlsafe_b64decode(header_part + "=" * (-len(header_part) % 4)))
        payload = json.loads(base64.urlsafe_b64decode(payload_part + "=" * (-len(payload_part) % 4)))
        if header.get("alg") != "HS256" or not payload.get("sub") or int(payload.get("exp", 0)) <= int(time.time()):
            return None
        return payload
    except (ValueError, TypeError, json.JSONDecodeError, UnicodeDecodeError):
        return None


def create_workspace_invitation(workspace_id: str, email: str, role: str = "reviewer") -> str:
    if role != "reviewer":
        raise ValueError("Only reviewer invitations are supported.")
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    connection = _connect()
    try:
        workspace = connection.execute(
            "SELECT 1 FROM arena_workspaces WHERE workspace_id=?", (workspace_id,)
        ).fetchone()
        if not workspace:
            raise ValueError("Workspace was not found.")
        existing = connection.execute("SELECT 1 FROM arena_users WHERE email=? COLLATE NOCASE",
                                      (email.strip().lower(),)).fetchone()
        if existing:
            raise ValueError("This email already has an ARENA account. Reviewer invitations currently require a new account email.")
        connection.execute("""
            INSERT INTO arena_workspace_invitations
            (invitation_id, workspace_id, email, role, token_hash, expires_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (str(uuid.uuid4()), workspace_id, email.strip().lower(), role,
              token_hash, int(time.time()) + 60 * 60 * 24 * 7))
        connection.commit()
    finally:
        connection.close()
    return token


def create_account(full_name: str, email: str, workspace_name: str, password: str,
                   invite_token: str | None = None) -> dict:
    user_id = str(uuid.uuid4())
    password_hash, password_salt = _hash_password(password)
    connection = _connect()
    try:
        connection.execute("BEGIN IMMEDIATE")
        if invite_token:
            token_hash = hashlib.sha256(invite_token.encode("utf-8")).hexdigest()
            invitation = connection.execute("""
                SELECT invitation_id, workspace_id, role FROM arena_workspace_invitations
                WHERE token_hash=? AND email=? COLLATE NOCASE AND used_at IS NULL AND expires_at>?
            """, (token_hash, email.strip().lower(), int(time.time()))).fetchone()
            if not invitation:
                raise ValueError("This workspace invitation is invalid, expired, already used, or addressed to another email.")
            connection.execute(
                "INSERT INTO arena_users(user_id, full_name, email, password_hash, password_salt, password_iterations) VALUES (?, ?, ?, ?, ?, ?)",
                (user_id, full_name.strip(), email.strip().lower(), password_hash, password_salt, PBKDF2_ITERATIONS),
            )
            connection.execute("""
                INSERT INTO arena_workspace_members(workspace_id, user_id, role)
                VALUES (?, ?, ?)
            """, (invitation["workspace_id"], user_id, invitation["role"]))
            connection.execute("UPDATE arena_workspace_invitations SET used_at=? WHERE invitation_id=?",
                               (int(time.time()), invitation["invitation_id"]))
        else:
            workspace_id = str(uuid.uuid4())
            connection.execute(
                "INSERT INTO arena_users(user_id, full_name, email, password_hash, password_salt, password_iterations) VALUES (?, ?, ?, ?, ?, ?)",
                (user_id, full_name.strip(), email.strip().lower(), password_hash, password_salt, PBKDF2_ITERATIONS),
            )
            connection.execute(
                "INSERT INTO arena_workspaces(workspace_id, owner_user_id, name) VALUES (?, ?, ?)",
                (workspace_id, user_id, workspace_name.strip()),
            )
            connection.execute("""
                INSERT INTO arena_workspace_members(workspace_id, user_id, role)
                VALUES (?, ?, 'owner')
            """, (workspace_id, user_id))
        connection.commit()
    except sqlite3.IntegrityError as exc:
        connection.rollback()
        if "email" in str(exc).lower():
            raise ValueError("An account with this email already exists. Sign in instead.") from exc
        raise
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
    return {"token": _issue_token(user_id), "user": get_user(user_id)}


def authenticate(email: str, password: str) -> dict | None:
    connection = _connect()
    try:
        row = connection.execute(
            "SELECT user_id, password_hash, password_salt, password_iterations FROM arena_users WHERE email=? COLLATE NOCASE",
            (email.strip().lower(),),
        ).fetchone()
    finally:
        connection.close()
    if not row or not _verify_password(password, row["password_hash"], row["password_salt"], row["password_iterations"]):
        return None
    user = get_user(row["user_id"])
    return {"token": _issue_token(row["user_id"]), "user": user}


def get_user(user_id: str) -> dict | None:
    connection = _connect()
    try:
        row = connection.execute("""
            SELECT u.user_id, u.full_name, u.email, u.created_at,
                   COALESCE(m.workspace_id, w.workspace_id) AS workspace_id,
                   COALESCE(member_workspace.name, w.name) AS workspace_name,
                   COALESCE(m.role, 'owner') AS workspace_role
            FROM arena_users u
            LEFT JOIN arena_workspaces w ON w.owner_user_id=u.user_id
            LEFT JOIN arena_workspace_members m ON m.user_id=u.user_id
            LEFT JOIN arena_workspaces member_workspace ON member_workspace.workspace_id=m.workspace_id
            WHERE u.user_id=?
        """, (user_id,)).fetchone()
        return dict(row) if row else None
    finally:
        connection.close()
