from __future__ import annotations

import base64
import hashlib
import secrets

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:  # Keep the existing ARENA ZIP flow bootable before the optional GitHub dependency is installed.
    Fernet = None
    InvalidToken = Exception

from fastapi import HTTPException, Request

from .config import SESSION_COOKIE_NAME, encryption_key
from .storage import get_session, update_session_tokens


def _fernet():
    if Fernet is None:
        raise HTTPException(status_code=503, detail="GitHub integration is temporarily unavailable. Please try again later.")
    key = encryption_key()
    if not key:
        raise HTTPException(status_code=503, detail="GitHub integration is temporarily unavailable. Please try again later.")
    try:
        return Fernet(key.encode("ascii"))
    except Exception:
        raise HTTPException(status_code=503, detail="GitHub integration is temporarily unavailable. Please try again later.") from None


def encrypt_text(value: str) -> str:
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_text(value: str) -> str:
    try:
        return _fernet().decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeError, ValueError):
        raise HTTPException(
            status_code=503,
            detail="The saved GitHub connection is unavailable. Reconnect GitHub and try again.",
        ) from None


def make_pkce_pair() -> tuple[str, str]:
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(48)).decode("ascii").rstrip("=")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return verifier, challenge


def session_id_from_request(request: Request) -> str | None:
    value = request.cookies.get(SESSION_COOKIE_NAME)
    if not value or len(value) > 200:
        return None
    return value


def load_github_connection(request: Request, *, refresh: bool = True) -> tuple[str, dict]:
    session_id = session_id_from_request(request)
    if not session_id:
        raise HTTPException(status_code=401, detail="Connect your GitHub account to continue.")
    record = get_session(session_id)
    if not record:
        raise HTTPException(status_code=401, detail="Your GitHub session has expired. Reconnect your account.")
    access_token = decrypt_text(record["encrypted_access_token"])
    expires_at = record.get("access_expires_at")
    if refresh and expires_at is not None and float(expires_at) <= __import__("time").time() + 60:
        refresh_encrypted = record.get("encrypted_refresh_token")
        refresh_expires = record.get("refresh_expires_at")
        if not refresh_encrypted or (refresh_expires is not None and float(refresh_expires) <= __import__("time").time()):
            raise HTTPException(status_code=401, detail="Your GitHub authorization expired. Reconnect to continue.")
        from .service import refresh_user_token
        from .client import GitHubAPIError
        try:
            tokens = refresh_user_token(decrypt_text(refresh_encrypted))
        except GitHubAPIError as exc:
            raise HTTPException(status_code=401, detail="GitHub authorization expired or could not be refreshed. Reconnect your account.") from exc
        access_token = tokens["access_token"]
        new_refresh = tokens.get("refresh_token") or decrypt_text(refresh_encrypted)
        expires_in = tokens.get("expires_in")
        refresh_expires_in = tokens.get("refresh_token_expires_in")
        access_expires_at = __import__("time").time() + float(expires_in) if expires_in else None
        refresh_expires_at = __import__("time").time() + float(refresh_expires_in) if refresh_expires_in else refresh_expires
        update_session_tokens(
            session_id,
            encrypt_text(access_token),
            encrypt_text(new_refresh) if new_refresh else None,
            access_expires_at,
            refresh_expires_at,
        )
        record["login"] = record["login"]
    return access_token, record
