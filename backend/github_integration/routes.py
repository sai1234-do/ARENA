from __future__ import annotations

import os

import base64

import hashlib

import hmac

import json

import logging

import re

import secrets

import tempfile

import time

import uuid

import urllib.parse

from pathlib import Path

from typing import Literal



from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request

from auth_routes import current_user

from fastapi.responses import RedirectResponse

from pydantic import BaseModel, Field



from .client import GitHubAPIError, download_zipball, github_request

from .config import (

    GITHUB_API_BASE,

    MAX_ARCHIVE_BYTES,

    OAUTH_STATE_TTL,

    SESSION_COOKIE_NAME,

    SESSION_MAX_AGE,

    STATE_COOKIE_NAME,

    cookie_samesite,

    cookie_secure,

    encryption_key,

    frontend_url,

    github_client_id,

    github_redirect_uri,

    validate_configuration,

    WORKSPACE,

)

from .security import decrypt_text, encrypt_text, load_github_connection, make_pkce_pair, session_id_from_request

from .service import exchange_authorization_code, github_user, token_expiries

from .storage import (

    consume_oauth_state,

    db_connect,

    delete_session,

    finish_commit_operation,

    get_assessment_source,

    get_commit_operation,

    reset_commit_operation_after_inspection,

    get_session,

    save_assessment_source,

    save_oauth_state,

    save_session,

    start_commit_operation,

    update_session_tokens,

)



logger = logging.getLogger("arena.github")

router = APIRouter(prefix="/arena/github", tags=["GitHub integration"])





class GitHubAssessmentRequest(BaseModel):

    center: Literal["security", "readiness"]

    owner: str = Field(min_length=1, max_length=100)

    repo: str = Field(min_length=1, max_length=100)

    branch: str = Field(min_length=1, max_length=250)

    commit_sha: str = Field(min_length=40, max_length=64)





class CommitFixRequest(BaseModel):

    accepted: bool

    commit_message: str | None = Field(default=None, max_length=180)





class CommitRetryInspectionRequest(BaseModel):

    confirmed_no_commit: bool





def _require_config() -> None:

    try:

        validate_configuration()

    except RuntimeError:

        logger.exception("GitHub integration configuration validation failed")

        raise HTTPException(

            status_code=503,

            detail="GitHub integration is temporarily unavailable. Please try again later.",

        ) from None





def _github_error(exc: GitHubAPIError) -> HTTPException:

    status = exc.status_code if 400 <= exc.status_code < 600 else 502

    # Messages are mapped by status; provider text is not returned to the browser.

    if status == 401:

        message = "GitHub authorization expired or was revoked. Reconnect your account."

    elif status == 403:

        message = "GitHub denied this action. Check repository access and permissions."

    elif status == 404:

        message = "The requested GitHub resource was not found or is not accessible."

    elif status == 409:

        message = "GitHub reported a conflict. Refresh the repository state and retry."

    elif status == 413:

        message = "Repository size limit exceeded. The current GitHub archive limit has been reached. Upgrade to increase the file limit, or assess a smaller repository snapshot."

    elif status == 422:

        message = "GitHub rejected the request. Refresh the repository state and retry."

    elif status == 429:

        message = "GitHub is rate-limiting requests. Wait briefly and retry."

    elif status >= 500:

        message = "GitHub is temporarily unavailable. Please try again later."

    else:

        message = "The GitHub request could not be completed. Check the repository settings and try again."

    return HTTPException(status_code=status, detail=message)





def _validate_owner_repo(owner: str, repo: str) -> None:

    # GitHub login/repository identifiers do not contain slashes, dot segments, or URL syntax.

    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", owner):

        raise HTTPException(status_code=400, detail="Invalid GitHub repository owner.")

    if not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", repo) or repo in {".", ".."}:

        raise HTTPException(status_code=400, detail="Invalid GitHub repository name.")





def _link_has_next(link_header: str | None) -> bool:

    return bool(link_header and re.search(r';\s*rel="next"', link_header))





def _api_path(owner: str, repo: str, suffix: str = "") -> str:

    return f"/repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}{suffix}"





def _repo_source_payload(row: dict) -> dict:

    return {

        "type": "github",

        "center": row["center"],

        "owner": row["owner"],

        "repo": row["repo"],

        "full_name": f'{row["owner"]}/{row["repo"]}',

        "repo_id": row.get("repo_id"),

        "branch": row["branch"],

        "commit_sha": row["commit_sha"],

        "repo_url": row["repo_url"],

        "github_login": row["github_login"],

        "created_at": row["created_at"],

    }





@router.get("/status")

def github_status(request: Request):

    configured = bool(github_client_id() and os.getenv("GITHUB_CLIENT_SECRET", "").strip() and encryption_key())

    session_id = session_id_from_request(request)

    if not session_id:

        return {"configured": configured, "connected": False, "login": None}

    record = get_session(session_id)

    if not record:

        return {"configured": configured, "connected": False, "login": None}

    return {

        "configured": configured,

        "connected": True,

        "login": record["login"],

        "avatar_url": record.get("avatar_url"),

        "token_expires_at": record.get("access_expires_at"),

        "authorization_model": "GitHub App user authorization",

    }





@router.get("/connect")

def github_connect():

    _require_config()

    state = secrets.token_urlsafe(32)

    verifier, challenge = make_pkce_pair()

    now = time.time()

    save_oauth_state(state, encrypt_text(verifier), now, now + OAUTH_STATE_TTL)

    params = {

        "client_id": github_client_id(),

        "redirect_uri": github_redirect_uri(),

        "state": state,

        "code_challenge": challenge,

        "code_challenge_method": "S256",

        "allow_signup": "false",

    }

    url = "https://github.com/login/oauth/authorize?" + urllib.parse.urlencode(params)

    response = RedirectResponse(url, status_code=302)

    response.set_cookie(

        STATE_COOKIE_NAME,

        state,

        max_age=OAUTH_STATE_TTL,

        httponly=True,

        secure=cookie_secure(),

        samesite=cookie_samesite(),

        path="/arena/github",

    )

    return response





@router.get("/callback")

def github_callback(request: Request, code: str | None = None, state: str | None = None,

                    error: str | None = None):

    frontend = frontend_url()

    failure = RedirectResponse(f"{frontend}/?github=error", status_code=303)

    failure.delete_cookie(STATE_COOKIE_NAME, path="/arena/github")

    if error or not code or not state:

        return failure

    state_cookie = request.cookies.get(STATE_COOKIE_NAME, "")

    if not state_cookie or not hmac.compare_digest(state_cookie, state):

        return failure

    encrypted_verifier = consume_oauth_state(state, time.time())

    if not encrypted_verifier:

        return failure

    try:

        _require_config()

        token_payload = exchange_authorization_code(code, github_redirect_uri(), decrypt_text(encrypted_verifier))

        access_token = str(token_payload["access_token"])

        user = github_user(access_token)

        session_id = secrets.token_urlsafe(40)

        access_expires_at, refresh_expires_at = token_expiries(token_payload)

        refresh_token = token_payload.get("refresh_token")

        save_session(

            session_id,

            user,

            encrypt_text(access_token),

            encrypt_text(str(refresh_token)) if refresh_token else None,

            access_expires_at,

            refresh_expires_at,

        )

        response = RedirectResponse(f"{frontend}/?github=connected", status_code=303)

        response.set_cookie(

            SESSION_COOKIE_NAME,

            session_id,

            max_age=SESSION_MAX_AGE,

            httponly=True,

            secure=cookie_secure(),

            samesite=cookie_samesite(),

            path="/arena/github",

        )

        response.delete_cookie(STATE_COOKIE_NAME, path="/arena/github")

        return response

    except Exception:

        # Never forward provider diagnostics or credentials to the browser.

        logger.exception("GitHub OAuth callback failed")

        return failure





@router.post("/disconnect")

def github_disconnect(request: Request):

    session_id = session_id_from_request(request)

    if session_id:

        delete_session(session_id)

    response = {"connected": False, "message": "GitHub disconnected from this ARENA browser session."}

    # Cookie deletion is performed by the response wrapper below.

    from fastapi.responses import JSONResponse

    result = JSONResponse(response)

    result.delete_cookie(SESSION_COOKIE_NAME, path="/arena/github")

    return result





@router.get("/repos")

def github_repositories(request: Request, q: str = Query(default="", max_length=100),

                        page: int = Query(default=1, ge=1, le=100),

                        per_page: int = Query(default=50, ge=1, le=100)):

    token, _ = load_github_connection(request)

    try:

        params = urllib.parse.urlencode({"sort": "updated", "direction": "desc", "per_page": per_page, "page": page, "type": "all"})

        payload, headers = github_request(token, "GET", f"/user/repos?{params}")

    except GitHubAPIError as exc:

        raise _github_error(exc)

    items = []

    for repo in payload if isinstance(payload, list) else []:

        full_name = str(repo.get("full_name") or "")

        if q and q.casefold() not in full_name.casefold() and q.casefold() not in str(repo.get("description") or "").casefold():

            continue

        items.append({

            "id": repo.get("id"),

            "name": repo.get("name"),

            "full_name": full_name,

            "owner": (repo.get("owner") or {}).get("login"),

            "private": bool(repo.get("private")),

            "default_branch": repo.get("default_branch") or "main",

            "html_url": repo.get("html_url"),

            "description": repo.get("description"),

            "can_push": (repo.get("permissions") or {}).get("push"),

            "archived": bool(repo.get("archived")),

            "disabled": bool(repo.get("disabled")),

        })

    return {"repositories": items, "page": page, "per_page": per_page, "has_more": _link_has_next(headers.get("link"))}





@router.get("/repos/{owner}/{repo}/branches")

def github_branches(request: Request, owner: str, repo: str,

                    page: int = Query(default=1, ge=1, le=100),

                    per_page: int = Query(default=100, ge=1, le=100)):

    _validate_owner_repo(owner, repo)

    token, _ = load_github_connection(request)

    params = urllib.parse.urlencode({"per_page": per_page, "page": page})

    try:

        payload, headers = github_request(token, "GET", _api_path(owner, repo, f"/branches?{params}"))

    except GitHubAPIError as exc:

        raise _github_error(exc)

    branches = [{"name": item.get("name"), "commit_sha": (item.get("commit") or {}).get("sha"), "protected": bool(item.get("protected"))}

                for item in payload if isinstance(payload, list)]

    return {"branches": branches, "page": page, "has_more": _link_has_next(headers.get("link"))}





@router.get("/repos/{owner}/{repo}/commits")

def github_commits(request: Request, owner: str, repo: str,

                   branch: str = Query(min_length=1, max_length=250),

                   page: int = Query(default=1, ge=1, le=100),

                   per_page: int = Query(default=20, ge=1, le=100)):

    _validate_owner_repo(owner, repo)

    token, _ = load_github_connection(request)

    params = urllib.parse.urlencode({"sha": branch, "per_page": per_page, "page": page})

    try:

        payload, headers = github_request(token, "GET", _api_path(owner, repo, f"/commits?{params}"))

    except GitHubAPIError as exc:

        raise _github_error(exc)

    commits = []

    for item in payload if isinstance(payload, list) else []:

        commit = item.get("commit") or {}

        author = commit.get("author") or {}

        commits.append({

            "sha": item.get("sha"),

            "short_sha": str(item.get("sha") or "")[:7],

            "message": str(commit.get("message") or "").splitlines()[0][:180],

            "author": author.get("name"),

            "date": author.get("date"),

            "html_url": item.get("html_url"),

        })

    return {"commits": commits, "page": page, "has_more": _link_has_next(headers.get("link"))}





@router.post("/assess", status_code=202)
def assess_github_repository(
    body: GitHubAssessmentRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    arena_user: dict = Depends(current_user),
):

    _validate_owner_repo(body.owner, body.repo)

    if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", body.commit_sha):

        raise HTTPException(status_code=400, detail="Select a valid full commit SHA. ARENA does not assess a moving branch name.")

    token, user = load_github_connection(request)

    workspace_id = str(arena_user.get("workspace_id") or "").strip()
    if not workspace_id:
        raise HTTPException(
            status_code=403,
            detail="Your account has no active workspace.",
        )

    try:

        repo_data, _ = github_request(token, "GET", _api_path(body.owner, body.repo))

        if repo_data.get("disabled") or repo_data.get("archived"):

            raise HTTPException(status_code=409, detail="This repository is archived or disabled. Choose an active repository or upload a ZIP snapshot.")

        commit_data, _ = github_request(token, "GET", _api_path(body.owner, body.repo, f"/commits/{urllib.parse.quote(body.commit_sha, safe='')}"))

        resolved_sha = str(commit_data.get("sha") or "")

        if resolved_sha.lower() != body.commit_sha.lower():

            raise HTTPException(status_code=409, detail="GitHub did not resolve the selected commit SHA exactly. Refresh commits and try again.")

        branch_path = f"/branches/{urllib.parse.quote(body.branch, safe='')}"

        branch_data, _ = github_request(token, "GET", _api_path(body.owner, body.repo, branch_path))

        if not branch_data.get("name"):

            raise HTTPException(status_code=409, detail="The selected branch no longer exists. Refresh the repository selection.")

        archive = download_zipball(token, body.owner, body.repo, resolved_sha, MAX_ARCHIVE_BYTES)

    except HTTPException:

        raise

    except GitHubAPIError as exc:

        raise _github_error(exc)



    import main as arena_main



    temp_path: Path | None = None

    try:

        with tempfile.NamedTemporaryFile(delete=False, suffix=".zip", dir=arena_main.UPLOAD_DIRECTORY) as temp_file:

            temp_path = Path(temp_file.name)

            temp_file.write(archive)

        ingestion = arena_main.extract_project_zip(temp_path)

        assessment_id = str(uuid.uuid4())

        project_metadata = {

            "project_id": ingestion.get("project_id"),

            "filename": f"{body.owner}-{body.repo}-{resolved_sha[:7]}.zip",

            "files_extracted": ingestion.get("file_count"),

            "source": "github",

            "repository": f"{body.owner}/{body.repo}",

            "repository_url": repo_data.get("html_url") or f"https://github.com/{body.owner}/{body.repo}",

            "branch": body.branch,

            "commit_sha": resolved_sha,

            "pinned_revision": True,

        }

        if body.center == "security":

            arena_main.create_assessment(

                assessment_id=assessment_id,

                project_id=ingestion["project_id"],

                filename=project_metadata["filename"],

                files_extracted=ingestion["file_count"],

                workspace_id=workspace_id,

            )

            arena_main.record_event(

                assessment_id, "assessment", "QUEUED",

                "Authorized GitHub snapshot accepted; assessment queued at a pinned commit.",

                details=project_metadata,

            )

            background_tasks.add_task(

                arena_main.run_assessment_task,

                assessment_id,

                str(ingestion["project_path"]),

                project_metadata,

            )

            status = "RUNNING"

        else:

            connection = arena_main._readiness_db()

            try:

                connection.execute(

                    "INSERT INTO production_readiness_jobs (assessment_id, status, filename, project_path, project_id, files_extracted, workspace_id) VALUES (?, ?, ?, ?, ?, ?, ?)",

                    (assessment_id, "RUNNING", project_metadata["filename"], str(ingestion["project_path"]), str(ingestion.get("project_id") or ""), int(ingestion.get("file_count") or 0), workspace_id),

                )

                connection.commit()

            finally:

                connection.close()

            background_tasks.add_task(

                arena_main.run_production_readiness_job,

                assessment_id,

                str(ingestion["project_path"]),

                project_metadata["filename"],

                ingestion.get("project_id"),

                ingestion.get("file_count"),

            )

            status = "RUNNING"

        save_assessment_source(

            assessment_id=assessment_id,

            center=body.center,

            owner=body.owner,

            repo=body.repo,

            repo_id=repo_data.get("id"),

            branch=body.branch,

            commit_sha=resolved_sha,

            repo_url=repo_data.get("html_url") or f"https://github.com/{body.owner}/{body.repo}",

            github_login=str(user["login"]),

            github_user_id=int(user["github_user_id"]),

        )

        source = {

            "type": "github", "center": body.center,

            "owner": body.owner, "repo": body.repo,

            "full_name": f"{body.owner}/{body.repo}",

            "repo_url": repo_data.get("html_url") or f"https://github.com/{body.owner}/{body.repo}",

            "branch": body.branch, "commit_sha": resolved_sha,

            "github_login": user["login"], "pinned_revision": True,

        }

        return {

            "success": True,

            "assessment_id": assessment_id,

            "status": status,

            "filename": project_metadata["filename"],

            "project": project_metadata,

            "source": source,

            "message": "GitHub snapshot pinned to the selected commit and queued. The ZIP upload path remains available.",

        }

    except HTTPException:

        raise

    except ValueError:

        raise HTTPException(

            status_code=400,

            detail="ARENA could not safely process this repository snapshot. Check the repository contents and retry.",

        ) from None

    except Exception:

        logger.exception("GitHub assessment could not start")

        raise HTTPException(

            status_code=500,

            detail="The GitHub snapshot could not be queued. The original repository was not changed; retry or use ZIP upload.",

        ) from None

    finally:

        if temp_path is not None:

            try:

                temp_path.unlink(missing_ok=True)

            except OSError:

                logger.warning("Temporary GitHub snapshot cleanup failed")





@router.get("/assessments/{assessment_id}/source")

def github_assessment_source(assessment_id: str):

    source = get_assessment_source(assessment_id)

    if not source:

        raise HTTPException(status_code=404, detail="This assessment was not created from a GitHub repository.")

    return _repo_source_payload(source)





@router.get("/assessments/{assessment_id}/fix-proposals/{proposal_id}/commit-status")

def get_github_fix_commit_status(assessment_id: str, proposal_id: str, request: Request):

    source = get_assessment_source(assessment_id)

    if not source or source.get("center") != "readiness":

        raise HTTPException(status_code=404, detail="GitHub fix commit status is unavailable for this assessment.")

    _, user = load_github_connection(request)

    same_account = (

        source.get("github_user_id") is not None

        and int(source["github_user_id"]) == int(user.get("github_user_id") or -1)

    ) or (

        source.get("github_user_id") is None

        and str(user.get("login", "")).casefold() == str(source.get("github_login", "")).casefold()

    )

    if not same_account:

        raise HTTPException(status_code=403, detail="Reconnect the GitHub account that created this assessment to view commit status.")

    operation = get_commit_operation(proposal_id, assessment_id)

    if not operation:

        return {"status": "NOT_STARTED", "assessment_id": assessment_id, "proposal_id": proposal_id}

    status = operation["status"]

    try:

        age_seconds = max(0.0, time.time() - __import__("datetime").datetime.fromisoformat(operation["updated_at"]).timestamp())

    except Exception:

        age_seconds = 0.0

    if status == "IN_PROGRESS" and age_seconds >= 300:

        status = "NEEDS_RECONCILIATION"

    return {

        "status": status,

        "assessment_id": assessment_id,

        "proposal_id": proposal_id,

        "branch": operation.get("branch_name"),

        "commit_sha": operation.get("commit_sha"),

        "commit_url": operation.get("commit_url"),

        "error": (

            "The previous GitHub operation could not be confirmed. Inspect the branch and commit history before retrying."

            if operation.get("error") else None

        ),

        "updated_at": operation.get("updated_at"),

        "manual_inspection_required": status == "NEEDS_RECONCILIATION",

    }





@router.post("/assessments/{assessment_id}/fix-proposals/{proposal_id}/retry-after-inspection")

def allow_github_fix_retry_after_inspection(assessment_id: str, proposal_id: str,

                                           body: CommitRetryInspectionRequest, request: Request):

    if body.confirmed_no_commit is not True:

        raise HTTPException(status_code=400, detail="Confirm that you inspected the repository and found no successful commit before retrying.")

    source = get_assessment_source(assessment_id)

    if not source or source.get("center") != "readiness":

        raise HTTPException(status_code=404, detail="GitHub fix commit status is unavailable for this assessment.")

    _, user = load_github_connection(request)

    same_account = (

        source.get("github_user_id") is not None

        and int(source["github_user_id"]) == int(user.get("github_user_id") or -1)

    ) or (

        source.get("github_user_id") is None

        and str(user.get("login", "")).casefold() == str(source.get("github_login", "")).casefold()

    )

    if not same_account:

        raise HTTPException(status_code=403, detail="Reconnect the GitHub account that created this assessment before retrying.")

    operation = get_commit_operation(proposal_id, assessment_id)

    if not operation:

        return {"status": "NOT_STARTED", "retry_allowed": True}

    if operation["status"] == "IN_PROGRESS":

        try:

            age_seconds = max(0.0, time.time() - __import__("datetime").datetime.fromisoformat(operation["updated_at"]).timestamp())

        except Exception:

            age_seconds = 0.0

        if age_seconds < 300:

            raise HTTPException(status_code=409, detail="The previous attempt is still within its safety window. Refresh status and wait before reconciling.")

        # Only move to the reconciliation state after the safety window has elapsed.

        finish_commit_operation(proposal_id, "NEEDS_RECONCILIATION", operation.get("branch_name"), error="Commit outcome is unknown; inspect GitHub before retrying.")

    if not reset_commit_operation_after_inspection(proposal_id, assessment_id):

        raise HTTPException(status_code=409, detail="This commit attempt is not awaiting manual reconciliation.")

    return {"status": "RETRY_ALLOWED", "retry_allowed": True, "message": "Retry is allowed after your explicit confirmation. ARENA will create a new branch; inspect any leftover branch from the previous attempt first."}





@router.post("/assessments/{assessment_id}/fix-proposals/{proposal_id}/commit")
def commit_readiness_fix_to_github(
    assessment_id: str,
    proposal_id: str,
    body: CommitFixRequest,
    request: Request,
):
    """Commit an explicitly approved fix to a new branch from current default HEAD.

    The assessment remains pinned for evidence and local source validation. The
    commit target is intentionally resolved from the repository's current
    default branch at commit time, not from the originally selected revision.
    """
    if body.accepted is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit consent is required before creating a GitHub branch and commit.",
        )

    source = get_assessment_source(assessment_id)
    if not source or source.get("center") != "readiness":
        raise HTTPException(
            status_code=409,
            detail="GitHub commits are available only for a Production Readiness assessment created from an authorized repository.",
        )

    token, user = load_github_connection(request)
    same_account = (
        source.get("github_user_id") is not None
        and int(source["github_user_id"]) == int(user.get("github_user_id") or -1)
    ) or (
        source.get("github_user_id") is None
        and str(user.get("login", "")).casefold()
        == str(source.get("github_login", "")).casefold()
    )
    if not same_account:
        raise HTTPException(
            status_code=403,
            detail="Reconnect the same GitHub account that created this assessment before committing a fix.",
        )

    import main as arena_main

    connection = arena_main._readiness_db()
    try:
        proposal = connection.execute(
            "SELECT * FROM production_readiness_fix_proposals WHERE proposal_id=? AND assessment_id=?",
            (proposal_id, assessment_id),
        ).fetchone()
    finally:
        connection.close()

    if not proposal:
        raise HTTPException(status_code=404, detail="The controlled fix proposal was not found for this assessment.")
    if proposal["status"] != "PROPOSED":
        raise HTTPException(
            status_code=409,
            detail="This fix proposal is no longer in its proposed state. Prepare a fresh proposal before committing.",
        )

    # Keep the workspace path separate from the GitHub repository path. GitHub
    # ZIP snapshots can contain a generated top-level directory such as
    # owner-repo-<assessment-sha7>/, but that directory is not part of the repo.
    relative_path = str(proposal["relative_path"] or "")
    path_obj = Path(relative_path)
    if (
        not relative_path
        or path_obj.is_absolute()
        or "\\" in relative_path
        or any(part in {"", ".", ".."} for part in path_obj.parts)
    ):
        raise HTTPException(status_code=400, detail="The proposed source path failed repository-boundary validation.")
    if ".git" in path_obj.parts:
        raise HTTPException(status_code=400, detail="ARENA will not commit changes inside Git metadata.")

    owner = str(source["owner"])
    repo = str(source["repo"])
    assessment_sha = str(source["commit_sha"])
    expected_archive_root = f"{owner}-{repo}-{assessment_sha[:7]}"
    repo_parts = list(path_obj.parts)
    if repo_parts and repo_parts[0].casefold() == expected_archive_root.casefold():
        repo_parts = repo_parts[1:]
    github_path = "/".join(repo_parts)
    github_path_obj = Path(github_path)
    if (
        not github_path
        or github_path_obj.is_absolute()
        or any(part in {"", ".", ".."} for part in github_path_obj.parts)
        or ".git" in github_path_obj.parts
    ):
        raise HTTPException(status_code=400, detail="The repository-relative source path failed validation.")

    readiness_connection = arena_main._readiness_db()
    try:
        readiness_job = readiness_connection.execute(
            "SELECT project_path FROM production_readiness_jobs WHERE assessment_id=?",
            (assessment_id,),
        ).fetchone()
    finally:
        readiness_connection.close()

    if not readiness_job or not readiness_job["project_path"]:
        raise HTTPException(
            status_code=410,
            detail="The assessed source workspace is no longer available. Re-run the review before committing.",
        )

    project_root = Path(readiness_job["project_path"]).resolve()
    try:
        _, local_file = arena_main._safe_project_file(str(project_root), relative_path)
        local_content = local_file.read_text(encoding="utf-8")
    except (OSError, UnicodeError, ValueError):
        raise HTTPException(
            status_code=409,
            detail="The assessed source file is no longer safely readable. Re-run the assessment.",
        ) from None

    local_hash = hashlib.sha256(local_content.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(local_hash, str(proposal["original_sha256"])):
        raise HTTPException(
            status_code=409,
            detail="The extracted source changed after this proposal was prepared. Re-run the review before committing.",
        )

    branch_name = None
    branch_created = False
    write_attempted = False
    operation_started = False

    try:
        repo_data, _ = github_request(token, "GET", _api_path(owner, repo))
        if repo_data.get("disabled") or repo_data.get("archived"):
            raise HTTPException(status_code=409, detail="This GitHub repository is archived or disabled. No commit was created.")
        permissions = repo_data.get("permissions") or {}
        if permissions.get("push") is False:
            raise HTTPException(
                status_code=403,
                detail="Your GitHub account does not have write access to this repository. No branch or commit was created.",
            )

        # Resolve HEAD from the repository's current default branch. The selected
        # assessment commit is deliberately not used as the branch base.
        default_branch = str(repo_data.get("default_branch") or "").strip()
        if not default_branch:
            raise HTTPException(status_code=409, detail="GitHub did not report a default branch. Refresh the repository and retry.")
        branch_data, _ = github_request(
            token,
            "GET",
            _api_path(owner, repo, f"/branches/{urllib.parse.quote(default_branch, safe='')}"),
        )
        latest_base_sha = str((branch_data.get("commit") or {}).get("sha") or "")
        if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", latest_base_sha):
            raise HTTPException(status_code=409, detail="Could not resolve the latest default-branch commit. No changes were made.")

        encoded_path = urllib.parse.quote(github_path, safe="/")
        try:
            remote_file, _ = github_request(
                token,
                "GET",
                _api_path(
                    owner,
                    repo,
                    f"/contents/{encoded_path}?ref={urllib.parse.quote(latest_base_sha, safe='')}",
                ),
            )
        except GitHubAPIError as exc:
            if exc.status_code == 404:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"The proposed file '{github_path}' does not exist at the current default-branch HEAD "
                        f"('{default_branch}'). No branch or commit was created. Refresh the assessment against the latest repository."
                    ),
                ) from None
            raise

        if remote_file.get("type") != "file" or not remote_file.get("sha"):
            raise HTTPException(status_code=409, detail="The proposed repository path is not a regular file at the latest default-branch commit.")

        try:
            encoded_remote = "".join(str(remote_file.get("content") or "").split())
            remote_content = base64.b64decode(encoded_remote, validate=True).decode("utf-8")
        except (ValueError, UnicodeError):
            raise HTTPException(
                status_code=422,
                detail="ARENA only commits a proposed fix to a UTF-8 text file. This file needs manual handling.",
            ) from None

        normalize_newlines = lambda value: str(value).replace("\r\n", "\n").replace("\r", "\n")
        normalized_remote = normalize_newlines(remote_content)
        normalized_original = normalize_newlines(proposal["original_content"])
        if not hmac.compare_digest(
            hashlib.sha256(normalized_remote.encode("utf-8")).hexdigest(),
            hashlib.sha256(normalized_original.encode("utf-8")).hexdigest(),
        ):
            raise HTTPException(
                status_code=409,
                detail=(
                    "The file has changed on GitHub since this assessment was created. "
                    "To protect newer work, ARENA stopped without committing. Run a fresh assessment and prepare a new fix."
                ),
            )

        remote_newline = "\r\n" if "\r\n" in remote_content else "\n"

    except HTTPException:
        raise
    except GitHubAPIError as exc:
        raise _github_error(exc)

    operation_state, existing = start_commit_operation(proposal_id, assessment_id)
    operation_started = True
    if operation_state == "COMMITTED" and existing:
        return {
            "status": "COMMITTED_TO_BRANCH",
            "branch": existing.get("branch_name"),
            "commit_sha": existing.get("commit_sha"),
            "commit_url": existing.get("commit_url"),
            "repository": f"{owner}/{repo}",
            "idempotent_replay": True,
            "default_branch_modified": False,
            "tests_executed": False,
            "verification_status": "NOT_VERIFIED",
        }
    if operation_state == "IN_PROGRESS":
        raise HTTPException(status_code=409, detail="A commit attempt for this proposal is already in progress. Refresh commit status before retrying.")
    if operation_state == "NEEDS_RECONCILIATION":
        raise HTTPException(
            status_code=409,
            detail="A previous GitHub response was ambiguous. Inspect the repository branch and commit history before retrying.",
        )

    try:
        for _ in range(3):
            branch_name = f"arena/fix/{assessment_id[:8]}-{proposal_id[:8]}-{secrets.token_hex(3)}"
            try:
                github_request(
                    token,
                    "POST",
                    _api_path(owner, repo, "/git/refs"),
                    {"ref": f"refs/heads/{branch_name}", "sha": latest_base_sha},
                )
                branch_created = True
                break
            except GitHubAPIError as exc:
                if exc.status_code == 422:
                    continue
                raise

        if not branch_created or not branch_name:
            raise GitHubAPIError(422, "GitHub could not create a unique fix branch after three attempts. No source file was changed.")

        commit_message = (body.commit_message or f"ARENA: {str(proposal['finding_id'])} controlled fix").strip()
        commit_message = re.sub(r"[\r\n\x00-\x1f]+", " ", commit_message)[:180] or "ARENA: controlled fix"
        proposed_text = normalize_newlines(proposal["proposed_content"])
        if remote_newline == "\r\n":
            proposed_text = proposed_text.replace("\n", "\r\n")
        encoded_content = base64.b64encode(proposed_text.encode("utf-8")).decode("ascii")

        write_attempted = True
        commit_data, _ = github_request(
            token,
            "PUT",
            _api_path(owner, repo, f"/contents/{encoded_path}"),
            {
                "message": commit_message,
                "content": encoded_content,
                "branch": branch_name,
                "sha": remote_file["sha"],
            },
        )
        commit = commit_data.get("commit") or {}
        commit_sha = str(commit.get("sha") or "")
        commit_url = str(commit.get("html_url") or commit_data.get("html_url") or f"https://github.com/{owner}/{repo}/commit/{commit_sha}")
        if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", commit_sha):
            raise GitHubAPIError(502, "GitHub did not return a verifiable commit SHA. Inspect the new branch before retrying.")

        finish_commit_operation(proposal_id, "COMMITTED", branch_name, commit_sha, commit_url)
        return {
            "status": "COMMITTED_TO_BRANCH",
            "proposal_id": proposal_id,
            "assessment_id": assessment_id,
            "repository": f"{owner}/{repo}",
            "branch": branch_name,
            "base_commit_sha": latest_base_sha,
            "assessment_commit_sha": assessment_sha,
            "default_branch": default_branch,
            "commit_sha": commit_sha,
            "commit_url": commit_url,
            "file": github_path,
            "default_branch_modified": False,
            "original_source_unchanged": True,
            "tests_executed": False,
            "verification_status": "NOT_VERIFIED",
            "message": (
                f"The approved fix was committed to a new branch based on the latest HEAD of '{default_branch}'. "
                "The default branch was not changed. The file was unchanged since assessment; review and test the branch before merging."
            ),
        }

    except Exception as exc:
        safe_to_remove_branch = not write_attempted or (
            isinstance(exc, GitHubAPIError) and 400 <= exc.status_code < 500
        )
        if branch_created and branch_name and safe_to_remove_branch:
            try:
                github_request(
                    token,
                    "DELETE",
                    _api_path(owner, repo, f"/git/refs/heads/{urllib.parse.quote(branch_name, safe='')}"),
                )
            except Exception:
                logger.warning("Could not clean up failed GitHub fix branch %s; inspect it manually.", branch_name)
        elif branch_created and branch_name and write_attempted:
            logger.error("GitHub commit outcome may be ambiguous; preserving branch for inspection: %s", branch_name)

        message = (
            "The previous GitHub operation could not be confirmed. Inspect the branch and commit history before retrying."
            if branch_created and write_attempted and not safe_to_remove_branch
            else "The GitHub fix operation could not be completed. No default-branch change was made."
        )
        operation_status = (
            "NEEDS_RECONCILIATION"
            if branch_created and write_attempted and not safe_to_remove_branch
            else "FAILED"
        )
        if operation_started:
            finish_commit_operation(proposal_id, operation_status, branch_name, error=message)

        if isinstance(exc, HTTPException):
            raise
        if isinstance(exc, GitHubAPIError):
            raise _github_error(exc)
        logger.exception("GitHub fix commit failed")
        raise HTTPException(
            status_code=502,
            detail="GitHub could not confirm the fix commit. Check the branch list before retrying; ARENA did not modify the default branch.",
        ) from None

