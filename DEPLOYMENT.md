# ARENA deployment preparation

## Current hosting layout
- Frontend: Vercel (Vite static build; `frontend` is the project root).
- Backend: Render Web Service (FastAPI; `backend` is the service root).
- Render health check: `/health`.

## Frontend build settings (Vercel)
- Root Directory: `frontend`
- Build Command: `npm run build`
- Output Directory: `dist`
- Environment Variable: `VITE_API_BASE_URL=https://YOUR-RENDER-SERVICE.onrender.com`

The frontend reads `VITE_API_BASE_URL` in both the main app and workspace storage component.
Vite variables are embedded at build time; redeploy the frontend after changing this value.

## Backend settings (Render)
The root `render.yaml` defines the service. Set these values in the Render dashboard:
- `ARENA_ALLOWED_ORIGINS=https://YOUR-VERCEL-DOMAIN.vercel.app`
- `ARENA_FRONTEND_URL=https://YOUR-VERCEL-DOMAIN.vercel.app`
- `ARENA_AUTH_SECRET`: generate a long random secret (at least 32 characters).
- `GROQ_API_KEY`: your rotated Groq API key.
- `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`: current GitHub OAuth App credentials.
- `GITHUB_REDIRECT_URI=https://YOUR-RENDER-SERVICE.onrender.com/arena/github/callback`
- `ARENA_GITHUB_ENCRYPTION_KEY`: a stable Fernet key generated with
  `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`

Update the GitHub OAuth App's Authorization callback URL to exactly match `GITHUB_REDIRECT_URI`.
Use exact HTTPS origins; do not add a trailing slash to `ARENA_ALLOWED_ORIGINS`.

## Critical persistence limitation
The current application stores accounts, assessments, usage indexes, GitHub sessions,
uploaded projects and generated files under `backend/workspace` using SQLite and local files.
Render's Free web service has an ephemeral filesystem. Data in that directory can be lost
when the service restarts, redeploys or moves hosts. The free service also sleeps when idle.
Do not onboard real users or store important project data on this deployment until durable
persistent storage and backups are configured. Render persistent disks require a paid plan;
do not attach one without explicitly approving the cost.

## Security before first push
- Do not commit `.env`, tokens, private keys, databases or `backend/workspace`.
- The root `.gitignore` excludes local runtime data and environment files while retaining
  `.env.example` templates.
- Rotate any credential that was included in an uploaded archive before deployment.
- Set `ARENA_AUTH_SECRET` to a stable secret; do not rely on the auto-created local secret
  file in an ephemeral deployment.
- Keep GitHub OAuth secrets and Groq credentials only in Render's environment settings.

## Pre-deployment verification
From `frontend`: `npm ci` then `npm run build`.
From `backend`: install `requirements.txt`, then run `python -c "from main import app; print(app.title)"`.
Then verify `/health`, registration/login, ZIP upload, usage accounting, assessments,
GitHub OAuth and report downloads on the deployed URLs.

## Important GitHub OAuth note
Vercel and Render default domains are different sites. GitHub integration uses secure,
cross-site cookies (`SameSite=None; Secure`) in this configuration, but browser third-party
cookie restrictions can still affect cookie-based GitHub sessions. Test the complete OAuth
connect/repository/assessment flow in the target browser. A shared custom domain or a
same-site deployment may be needed for reliable cookie behavior.
