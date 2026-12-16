from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import GITHUB_API_BASE, GITHUB_API_VERSION, GITHUB_TOKEN_URL, github_client_id, github_client_secret


class GitHubAPIError(Exception):
    def __init__(self, status_code: int, message: str, payload: dict[str, Any] | None = None):
        self.status_code = status_code
        self.payload = payload or {}
        self.message = message
        super().__init__(message)


def _safe_github_error(status: int, payload: dict[str, Any]) -> str:
    """Return stable user-facing text; never forward arbitrary provider messages."""
    if status == 401:
        return "GitHub authorization expired or was revoked. Reconnect your account."
    if status == 403:
        message = str(payload.get("message") or "").lower()
        if "rate limit" in message:
            return "GitHub API rate limit reached. Wait briefly and retry."
        return "GitHub denied this action. Check repository access and permissions."
    if status == 404:
        return "The requested GitHub resource was not found or is not accessible to this account."
    if status == 409:
        return "GitHub reported a conflict. Refresh the repository state and retry."
    if status == 413:
        return "The repository archive is too large for ARENA to process."
    if status == 422:
        return "GitHub rejected the request. Refresh the repository state and retry."
    if status == 429:
        return "GitHub is rate-limiting requests. Wait briefly and retry."
    if status >= 500:
        return "GitHub is temporarily unavailable. Please try again later."
    return "The GitHub request could not be completed. Check the repository settings and try again."


def github_request(token: str, method: str, path: str, body: dict | None = None,
                   *, timeout: float = 20.0) -> tuple[Any, dict[str, str]]:
    if not path.startswith("/") or path.startswith("//") or ".." in path.split("/"):
        raise ValueError("Unsafe GitHub API path")
    url = GITHUB_API_BASE + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, method=method.upper())
    request.add_header("Authorization", f"Bearer {token}")
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("X-GitHub-Api-Version", GITHUB_API_VERSION)
    request.add_header("User-Agent", "ARENA-Engineering-Intelligence")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            headers = {key.lower(): value for key, value in response.headers.items()}
    except urllib.error.HTTPError as exc:
        raw = exc.read(64 * 1024)
        try:
            payload = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            payload = {}
        raise GitHubAPIError(exc.code, _safe_github_error(exc.code, payload), payload) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GitHubAPIError(503, "Could not reach GitHub. Check the network connection and retry.") from exc
    if not raw:
        return None, headers
    try:
        return json.loads(raw.decode("utf-8")), headers
    except (UnicodeError, json.JSONDecodeError):
        raise GitHubAPIError(502, "GitHub returned an unreadable API response.") from None


def exchange_code(code: str, redirect_uri: str, code_verifier: str) -> dict[str, Any]:
    form = urllib.parse.urlencode({
        "client_id": github_client_id(),
        "client_secret": github_client_secret(),
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    }).encode("utf-8")
    request = urllib.request.Request(GITHUB_TOKEN_URL, data=form, method="POST")
    request.add_header("Accept", "application/json")
    request.add_header("Content-Type", "application/x-www-form-urlencoded")
    request.add_header("User-Agent", "ARENA-Engineering-Intelligence")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = json.loads(response.read(64 * 1024).decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, UnicodeError, json.JSONDecodeError):
        raise GitHubAPIError(502, "GitHub authorization exchange failed. Restart the connection flow and retry.") from None
    if payload.get("error") or not payload.get("access_token"):
        message = str(payload.get("error_description") or payload.get("error") or "Authorization was not granted.")
        raise GitHubAPIError(401, message[:200], payload)
    return payload


def refresh_token(refresh: str) -> dict[str, Any]:
    form = urllib.parse.urlencode({
        "client_id": github_client_id(),
        "client_secret": github_client_secret(),
        "grant_type": "refresh_token",
        "refresh_token": refresh,
    }).encode("utf-8")
    request = urllib.request.Request(GITHUB_TOKEN_URL, data=form, method="POST")
    request.add_header("Accept", "application/json")
    request.add_header("Content-Type", "application/x-www-form-urlencoded")
    request.add_header("User-Agent", "ARENA-Engineering-Intelligence")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = json.loads(response.read(64 * 1024).decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, UnicodeError, json.JSONDecodeError):
        raise GitHubAPIError(401, "GitHub authorization could not be refreshed. Reconnect your account.") from None
    if payload.get("error") or not payload.get("access_token"):
        raise GitHubAPIError(401, "GitHub authorization expired. Reconnect your account.", payload)
    return payload


def download_zipball(token: str, owner: str, repo: str, commit_sha: str, max_bytes: int) -> bytes:
    # This endpoint is fixed to api.github.com. GitHub may redirect to codeload.github.com.
    path = f"/repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}/zipball/{urllib.parse.quote(commit_sha, safe='')}"
    request = urllib.request.Request(GITHUB_API_BASE + path, method="GET")
    request.add_header("Authorization", f"Bearer {token}")
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("X-GitHub-Api-Version", GITHUB_API_VERSION)
    request.add_header("User-Agent", "ARENA-Engineering-Intelligence")
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            content_length = response.headers.get("Content-Length")
            if content_length and int(content_length) > max_bytes:
                raise GitHubAPIError(413, f"Repository archive exceeds ARENA's {max_bytes // (1024 * 1024)} MB limit.")
            chunks = []
            total = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise GitHubAPIError(413, f"Repository archive exceeds ARENA's {max_bytes // (1024 * 1024)} MB limit.")
                chunks.append(chunk)
            data = b"".join(chunks)
    except GitHubAPIError:
        raise
    except urllib.error.HTTPError as exc:
        raw = exc.read(64 * 1024)
        try:
            payload = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            payload = {}
        raise GitHubAPIError(exc.code, _safe_github_error(exc.code, payload), payload) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GitHubAPIError(503, "Could not download the repository archive from GitHub. Retry or use ZIP upload instead.") from exc
    if not data.startswith(b"PK\x03\x04"):
        raise GitHubAPIError(502, "GitHub did not return a valid ZIP archive. Try ZIP upload or a different commit.")
    return data
