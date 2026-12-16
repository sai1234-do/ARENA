from __future__ import annotations

import time
from typing import Any

from .client import exchange_code, github_request, refresh_token
from .security import decrypt_text, encrypt_text
from .storage import update_session_tokens


def exchange_authorization_code(code: str, redirect_uri: str, verifier: str) -> dict[str, Any]:
    return exchange_code(code, redirect_uri, verifier)


def refresh_user_token(refresh: str) -> dict[str, Any]:
    return refresh_token(refresh)


def github_user(access_token: str) -> dict[str, Any]:
    payload, _ = github_request(access_token, "GET", "/user")
    if not isinstance(payload, dict) or not payload.get("id") or not payload.get("login"):
        raise ValueError("GitHub did not return a valid account profile.")
    return payload


def token_expiries(token_payload: dict[str, Any]) -> tuple[float | None, float | None]:
    now = time.time()
    access = token_payload.get("expires_in")
    refresh = token_payload.get("refresh_token_expires_in")
    access_at = now + float(access) if access not in (None, "") else None
    refresh_at = now + float(refresh) if refresh not in (None, "") else None
    return access_at, refresh_at
