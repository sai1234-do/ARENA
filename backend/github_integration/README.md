# ARENA GitHub integration

This package adds GitHub authorization, repository/branch/commit selection, pinned-source assessments, and consent-gated fix commits without replacing the existing ZIP flow.

## GitHub App setup (free)

1. Create a **GitHub App** in GitHub Developer Settings. Use a descriptive name and your ARENA homepage.
2. Enable **Request user authorization (OAuth) during installation**.
3. Set the callback URL to `http://127.0.0.1:8000/arena/github/callback` for local development. A deployed environment must use its exact HTTPS backend callback URL.
4. Set repository permissions to **Contents: Read and write** and **Metadata: Read-only**. Do not request Administration, Actions, workflow, or other permissions for this flow.
5. Install the app only on the repositories you intend to authorize. Private repositories are only listed when the app is installed and the account can access them.
6. Copy the App's **Client ID** and generate a **Client Secret**. The Client ID is not the numeric App ID.

The app uses a GitHub App user access token with PKCE, state validation, encrypted server-side token storage, and token refresh. It does not store access tokens in browser storage or return tokens to React.

## Environment

Copy `.env.github.example` values into the backend's existing `.env` file; do not replace existing variables. Generate the encryption key once:

```powershell
python -m pip install -r requirements-github.txt
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Paste the generated value into `ARENA_GITHUB_ENCRYPTION_KEY`. Keep it stable across restarts; changing it makes existing encrypted sessions unreadable, so users must reconnect. Never commit `.env`, the SQLite workspace, OAuth secrets, or encryption keys.

For local development, run the same backend command already used for ARENA, for example `uvicorn main:app --reload`. The frontend defaults to `http://127.0.0.1:8000`; optionally set `VITE_ARENA_API_URL` in the frontend environment to the backend URL. Restart Vite after changing frontend environment variables.

For production, set `GITHUB_REDIRECT_URI` to the exact HTTPS callback, `ARENA_FRONTEND_URL` to the exact frontend origin, and `ARENA_ALLOWED_ORIGINS` to comma-separated exact origins. Set `ARENA_GITHUB_COOKIE_SECURE=true`. If frontend and backend are cross-site, set `ARENA_GITHUB_COOKIE_SAMESITE=none`; browsers may block third-party cookies, so same-site HTTPS hosting is preferable. Keep SQLite/workspace storage persistent on the backend host.

## Flow and safety

- ZIP uploads keep their existing endpoints and behavior.
- Both Security Command Center and Production Readiness can start from an authorized GitHub repository.
- Every GitHub assessment downloads a bounded archive for a full immutable commit SHA and records the repository, branch, SHA, and authorizing GitHub account.
- GitHub source review is static; ARENA does not execute repository code, install dependencies, run tests, or deploy.
- Production Readiness controlled fixes still require an explicit consent modal. For a GitHub assessment, Accept creates a new branch based on the pinned SHA and commits only the proposed file change. It never writes to the default branch, merges, opens a PR, or deploys.
- A remote file mismatch, changed extracted source, revoked authorization, missing write access, branch conflict, or GitHub API failure stops the operation. Failed branches are removed best-effort; if cleanup fails, the API logs the branch name so it can be inspected.
- A commit is marked `NOT_VERIFIED`. Review it in GitHub and run your own tests before creating a pull request or merging.
- The GitHub commit button appears only for a Production Readiness report whose source was GitHub. ZIP-based fixes retain the existing isolated-copy/download workflow.

## Validation

Run from the backend folder:

```powershell
python -m compileall -q main.py github_integration
python -m unittest discover -s github_integration -p "test_*.py" -v
```

These tests validate local helpers and route registration. A real OAuth, repository download, and commit test still requires a configured GitHub App and a repository where you have permission to write. Start with a disposable test repository and review the created branch before merging.
