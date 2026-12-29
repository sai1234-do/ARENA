"""ARENA authentication service backed by MongoDB.

Preserves:
- PBKDF2-SHA256 password hashing
- HS256 JWT authentication
- Existing ARENA auth API contracts
- Workspace creation and membership
- Reviewer invitations
- Compatibility with SQLite-imported MongoDB records
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import uuid
from pathlib import Path

from pymongo import ASCENDING
from pymongo.errors import DuplicateKeyError

from mongodb_store import get_database, mongodb_enabled


PBKDF2_ITERATIONS = 310_000
TOKEN_TTL_SECONDS = 60 * 60 * 8

BACKEND_DIR = Path(__file__).resolve().parent
WORKSPACE_DIR = BACKEND_DIR / "workspace"
SECRET_PATH = WORKSPACE_DIR / ".arena_auth_secret"


# ---------------------------------------------------------------------
# Authentication secret
# ---------------------------------------------------------------------

def _secret() -> bytes:
    configured = os.getenv("ARENA_AUTH_SECRET", "").strip()

    if configured:
        return configured.encode("utf-8")

    WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)

    try:
        if SECRET_PATH.exists():
            value = SECRET_PATH.read_bytes()
            if len(value) >= 32:
                return value

        value = secrets.token_bytes(48)

        descriptor = os.open(
            str(SECRET_PATH),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )

        with os.fdopen(descriptor, "wb") as stream:
            stream.write(value)

        return value

    except FileExistsError:
        value = SECRET_PATH.read_bytes()

        if len(value) >= 32:
            return value

        raise RuntimeError(
            "ARENA authentication secret file is invalid."
        )


# ---------------------------------------------------------------------
# MongoDB initialization
# ---------------------------------------------------------------------

def initialize_auth_store() -> None:
    """Create indexes and normalize previously imported user records."""

    if not mongodb_enabled():
        return

    db = get_database()

    # Backfill normalized email for users imported from SQLite.
    # This must happen before creating the unique index.
    for user in db.arena_users.find(
        {"email_normalized": {"$exists": False}},
        {"_id": 1, "email": 1},
    ):
        normalized = str(user.get("email") or "").strip().lower()

        if normalized:
            db.arena_users.update_one(
                {"_id": user["_id"]},
                {"$set": {"email_normalized": normalized}},
            )

    # Normalize existing email_normalized values.
    for user in db.arena_users.find(
        {"email_normalized": {"$type": "string"}},
        {"_id": 1, "email_normalized": 1},
    ):
        normalized = user["email_normalized"].strip().lower()

        if normalized != user["email_normalized"]:
            db.arena_users.update_one(
                {"_id": user["_id"]},
                {"$set": {"email_normalized": normalized}},
            )

    db.arena_users.create_index(
        [("user_id", ASCENDING)],
        unique=True,
        partialFilterExpression={"user_id": {"$type": "string"}},
        name="uq_arena_users_user_id",
    )

    db.arena_users.create_index(
        [("email_normalized", ASCENDING)],
        unique=True,
        partialFilterExpression={
            "email_normalized": {"$type": "string"}
        },
        name="uq_arena_users_email_normalized",
    )

    db.arena_workspaces.create_index(
        [("workspace_id", ASCENDING)],
        unique=True,
        partialFilterExpression={
            "workspace_id": {"$type": "string"}
        },
        name="uq_arena_workspaces_workspace_id",
    )

    db.arena_workspaces.create_index(
        [("owner_user_id", ASCENDING)],
        unique=True,
        partialFilterExpression={
            "owner_user_id": {"$type": "string"}
        },
        name="uq_arena_workspaces_owner",
    )

    db.arena_workspace_members.create_index(
        [("user_id", ASCENDING)],
        unique=True,
        partialFilterExpression={
            "user_id": {"$type": "string"}
        },
        name="uq_arena_workspace_members_user",
    )

    db.arena_workspace_members.create_index(
        [("workspace_id", ASCENDING)],
        name="idx_arena_workspace_members_workspace",
    )

    db.arena_workspace_invitations.create_index(
        [("invitation_id", ASCENDING)],
        unique=True,
        partialFilterExpression={
            "invitation_id": {"$type": "string"}
        },
        name="uq_arena_invitations_id",
    )

    db.arena_workspace_invitations.create_index(
        [("token_hash", ASCENDING)],
        unique=True,
        partialFilterExpression={
            "token_hash": {"$type": "string"}
        },
        name="uq_arena_invitations_token",
    )


# ---------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------

def _hash_password(
    password: str,
    salt: bytes | None = None,
) -> tuple[str, str]:

    salt = salt or secrets.token_bytes(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )

    return (
        base64.b64encode(digest).decode("ascii"),
        base64.b64encode(salt).decode("ascii"),
    )


def _verify_password(
    password: str,
    encoded_hash: str,
    encoded_salt: str,
    iterations: int,
) -> bool:

    try:
        salt = base64.b64decode(
            encoded_salt,
            validate=True,
        )

        expected = base64.b64decode(
            encoded_hash,
            validate=True,
        )

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            int(iterations),
        )

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------
# JWT handling
# ---------------------------------------------------------------------

def _b64(data: bytes) -> str:
    return (
        base64.urlsafe_b64encode(data)
        .rstrip(b"=")
        .decode("ascii")
    )


def _issue_token(user_id: str) -> str:

    now = int(time.time())

    header = _b64(
        json.dumps(
            {"alg": "HS256", "typ": "JWT"},
            separators=(",", ":"),
        ).encode()
    )

    payload = _b64(
        json.dumps(
            {
                "sub": user_id,
                "iat": now,
                "exp": now + TOKEN_TTL_SECONDS,
            },
            separators=(",", ":"),
        ).encode()
    )

    signing_input = f"{header}.{payload}".encode("ascii")

    signature = hmac.new(
        _secret(),
        signing_input,
        hashlib.sha256,
    ).digest()

    return f"{header}.{payload}.{_b64(signature)}"


def verify_token(token: str) -> dict | None:

    try:
        header_part, payload_part, signature_part = token.split(".")

        signing_input = (
            f"{header_part}.{payload_part}".encode("ascii")
        )

        expected = hmac.new(
            _secret(),
            signing_input,
            hashlib.sha256,
        ).digest()

        supplied = base64.urlsafe_b64decode(
            signature_part
            + "=" * (-len(signature_part) % 4)
        )

        if not hmac.compare_digest(expected, supplied):
            return None

        header = json.loads(
            base64.urlsafe_b64decode(
                header_part + "=" * (-len(header_part) % 4)
            )
        )

        payload = json.loads(
            base64.urlsafe_b64decode(
                payload_part + "=" * (-len(payload_part) % 4)
            )
        )

        if header.get("alg") != "HS256":
            return None

        if not payload.get("sub"):
            return None

        if int(payload.get("exp", 0)) <= int(time.time()):
            return None

        return payload

    except (
        ValueError,
        TypeError,
        json.JSONDecodeError,
        UnicodeDecodeError,
    ):
        return None


# ---------------------------------------------------------------------
# User lookup
# ---------------------------------------------------------------------

def get_user(user_id: str) -> dict | None:

    db = get_database()

    user = db.arena_users.find_one(
        {"user_id": user_id}
    )

    if not user:
        return None

    member = db.arena_workspace_members.find_one(
        {"user_id": user_id}
    )

    workspace = None

    if member:
        workspace = db.arena_workspaces.find_one(
            {"workspace_id": member.get("workspace_id")}
        )

    if not workspace:
        workspace = db.arena_workspaces.find_one(
            {"owner_user_id": user_id}
        )

    workspace_id = (
        (member or {}).get("workspace_id")
        or (workspace or {}).get("workspace_id")
    )

    workspace_name = (
        (workspace or {}).get("name")
        or "My workspace"
    )

    workspace_role = (
        (member or {}).get("role")
        or "owner"
    )

    return {
        "user_id": user.get("user_id"),
        "full_name": user.get("full_name", ""),
        "email": user.get("email", ""),
        "created_at": user.get("created_at"),
        "workspace_id": workspace_id,
        "workspace_name": workspace_name,
        "workspace_role": workspace_role,
    }


# ---------------------------------------------------------------------
# Workspace invitations
# ---------------------------------------------------------------------

def create_workspace_invitation(
    workspace_id: str,
    email: str,
    role: str = "reviewer",
) -> str:

    if role != "reviewer":
        raise ValueError(
            "Only reviewer invitations are supported."
        )

    db = get_database()

    workspace = db.arena_workspaces.find_one(
        {"workspace_id": workspace_id}
    )

    if not workspace:
        raise ValueError("Workspace was not found.")

    normalized_email = email.strip().lower()

    existing = db.arena_users.find_one(
        {
            "$or": [
                {"email_normalized": normalized_email},
                {"email": normalized_email},
            ]
        }
    )

    if existing:
        raise ValueError(
            "This email already has an ARENA account. "
            "Reviewer invitations currently require a new account email."
        )

    token = secrets.token_urlsafe(32)

    token_hash = hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()

    invitation = {
        "invitation_id": str(uuid.uuid4()),
        "workspace_id": workspace_id,
        "email": normalized_email,
        "role": role,
        "token_hash": token_hash,
        "expires_at": int(time.time()) + 60 * 60 * 24 * 7,
        "used_at": None,
        "created_at": int(time.time()),
    }

    db.arena_workspace_invitations.insert_one(invitation)

    return token


# ---------------------------------------------------------------------
# Account creation
# ---------------------------------------------------------------------

def create_account(
    full_name: str,
    email: str,
    workspace_name: str,
    password: str,
    invite_token: str | None = None,
) -> dict:

    db = get_database()

    user_id = str(uuid.uuid4())

    normalized_email = email.strip().lower()

    password_hash, password_salt = _hash_password(password)

    now = int(time.time())

    def transaction(session):

        existing = db.arena_users.find_one(
            {
                "$or": [
                    {"email_normalized": normalized_email},
                    {"email": normalized_email},
                ]
            },
            session=session,
        )

        if existing:
            raise ValueError(
                "An account with this email already exists. Sign in instead."
            )

        user_document = {
            "user_id": user_id,
            "full_name": full_name.strip(),
            "email": normalized_email,
            "email_normalized": normalized_email,
            "password_hash": password_hash,
            "password_salt": password_salt,
            "password_iterations": PBKDF2_ITERATIONS,
            "created_at": now,
        }

        if invite_token:

            token_hash = hashlib.sha256(
                invite_token.encode("utf-8")
            ).hexdigest()

            invitation = db.arena_workspace_invitations.find_one(
                {
                    "token_hash": token_hash,
                    "email": normalized_email,
                    "used_at": None,
                    "expires_at": {"$gt": now},
                },
                session=session,
            )

            if not invitation:
                raise ValueError(
                    "This workspace invitation is invalid, expired, "
                    "already used, or addressed to another email."
                )

            db.arena_users.insert_one(
                user_document,
                session=session,
            )

            db.arena_workspace_members.insert_one(
                {
                    "workspace_id": invitation["workspace_id"],
                    "user_id": user_id,
                    "role": invitation["role"],
                    "created_at": now,
                },
                session=session,
            )

            updated = db.arena_workspace_invitations.update_one(
                {
                    "_id": invitation["_id"],
                    "used_at": None,
                },
                {
                    "$set": {"used_at": now}
                },
                session=session,
            )

            if updated.modified_count != 1:
                raise ValueError(
                    "This workspace invitation has already been used."
                )

        else:

            workspace_id = str(uuid.uuid4())

            db.arena_users.insert_one(
                user_document,
                session=session,
            )

            db.arena_workspaces.insert_one(
                {
                    "workspace_id": workspace_id,
                    "owner_user_id": user_id,
                    "name": workspace_name.strip(),
                    "created_at": now,
                },
                session=session,
            )

            db.arena_workspace_members.insert_one(
                {
                    "workspace_id": workspace_id,
                    "user_id": user_id,
                    "role": "owner",
                    "created_at": now,
                },
                session=session,
            )

    try:
        with db.client.start_session() as session:
            session.with_transaction(transaction)

    except ValueError:
        raise

    except DuplicateKeyError as exc:
        raise ValueError(
            "An account with this email already exists. Sign in instead."
        ) from exc

    user = get_user(user_id)

    if not user:
        raise RuntimeError(
            "Account was created but could not be loaded."
        )

    return {
        "token": _issue_token(user_id),
        "user": user,
    }


# ---------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------

def authenticate(
    email: str,
    password: str,
) -> dict | None:

    db = get_database()

    normalized_email = email.strip().lower()

    user = db.arena_users.find_one(
        {
            "$or": [
                {"email_normalized": normalized_email},
                {"email": normalized_email},
            ]
        }
    )

    if not user:
        return None

    valid = _verify_password(
        password,
        user.get("password_hash", ""),
        user.get("password_salt", ""),
        user.get("password_iterations", PBKDF2_ITERATIONS),
    )

    if not valid:
        return None

    user_id = user.get("user_id")

    if not user_id:
        return None

    public_user = get_user(user_id)

    if not public_user:
        return None

    return {
        "token": _issue_token(user_id),
        "user": public_user,
    }


# ---------------------------------------------------------------------
# Initialize safely
# ---------------------------------------------------------------------

# auth_routes.py also calls initialize_auth_store().
# The guard makes both calls safe when MongoDB is not configured.
if mongodb_enabled():
    initialize_auth_store()