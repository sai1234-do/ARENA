from __future__ import annotations

import os
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
try:
    from dotenv import load_dotenv
    load_dotenv(BACKEND_ROOT / ".env")
except ImportError:
    # Production environments can inject variables directly; python-dotenv is optional.
    pass

WORKSPACE = BACKEND_ROOT / "workspace"
WORKSPACE.mkdir(parents=True, exist_ok=True)
GITHUB_DB_PATH = WORKSPACE / "github_integration.sqlite3"
READINESS_DB_PATH = WORKSPACE / "production_readiness_jobs.sqlite3"

GITHUB_API_BASE = "https://api.github.com"
GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_API_VERSION = "2022-11-28"
SESSION_COOKIE_NAME = "arena_github_session"
STATE_COOKIE_NAME = "arena_github_oauth_state"
SESSION_MAX_AGE = 60 * 60 * 24 * 30
OAUTH_STATE_TTL = 600
MAX_ARCHIVE_BYTES = int(os.getenv("ARENA_GITHUB_MAX_ARCHIVE_BYTES", str(40 * 1024 * 1024)))


def github_client_id() -> str:
    return os.getenv("GITHUB_CLIENT_ID", "").strip()


def github_client_secret() -> str:
    return os.getenv("GITHUB_CLIENT_SECRET", "").strip()


def github_redirect_uri() -> str:
    return os.getenv(
        "GITHUB_REDIRECT_URI",
        "http://127.0.0.1:8000/arena/github/callback",
    ).strip()


def frontend_url() -> str:
    return os.getenv("ARENA_FRONTEND_URL", "http://localhost:5173").strip().rstrip("/")


def cookie_secure() -> bool:
    raw = os.getenv("ARENA_GITHUB_COOKIE_SECURE", "").strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    return github_redirect_uri().lower().startswith("https://")


def cookie_samesite() -> str:
    value = os.getenv("ARENA_GITHUB_COOKIE_SAMESITE", "lax").strip().lower()
    if value not in {"lax", "strict", "none"}:
        value = "lax"
    if value == "none" and not cookie_secure():
        # Browsers reject SameSite=None cookies unless Secure is also enabled.
        return "lax"
    return value


def encryption_key() -> str:
    return os.getenv("ARENA_GITHUB_ENCRYPTION_KEY", "").strip()


def validate_configuration() -> None:
    missing = []
    if not github_client_id():
        missing.append("GITHUB_CLIENT_ID")
    if not github_client_secret():
        missing.append("GITHUB_CLIENT_SECRET")
    if not encryption_key():
        missing.append("ARENA_GITHUB_ENCRYPTION_KEY")
    if missing:
        raise RuntimeError("GitHub integration is not configured. Set: " + ", ".join(missing))
    if MAX_ARCHIVE_BYTES < 1 * 1024 * 1024 or MAX_ARCHIVE_BYTES > 200 * 1024 * 1024:
        raise RuntimeError("ARENA_GITHUB_MAX_ARCHIVE_BYTES must be between 1 MB and 200 MB.")
