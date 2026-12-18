# ARENA
### Autonomous Red-Team Evolution & Robustness Engine

**Challenge what your code hides.**

ARENA is an evidence-led software security assessment platform built to examine projects, surface potential weaknesses, challenge security hypotheses, and help developers understand what the available evidence supports.

**[Explore ARENA](https://arena-seven-neon.vercel.app/) · [GitHub Repository](https://github.com/sai1234-do/ARENA)**

**EXAMINE → CHALLENGE → VERIFY**

---

## Overview

Software security is not just about producing a list of possible vulnerabilities. Findings need context, review, and evidence.

ARENA brings project ingestion, GitHub-based source selection, a multi-stage assessment workflow, security findings, engineering-readiness reviews, reporting, and security transparency features into one workspace.

The platform is under active development. Capabilities and interfaces may evolve as the product develops.

## Features

### 1. Project Hub
Bring projects into ARENA through:
- ZIP archive uploads.
- GitHub source control integration.

### 2. GitHub Integration
Connect an authorized GitHub account and:
1. Discover accessible repositories.
2. Select a repository.
3. Choose a branch.
4. Browse available commits.
5. Pin an exact commit for assessment.

ARENA uses a read-only source snapshot for this workflow. It does not push assessment changes to the selected repository.

### 3. Multi-Stage Security Assessment

ARENA organizes its assessment workflow into multiple stages:

| Stage | Purpose |
|---|---|
| Scanner | Examines the supplied project for relevant signals. |
| Understanding | Builds context about the project. |
| Prediction | Identifies potential security concerns for examination. |
| Supervisor | Reviews and coordinates assessment decisions. |
| Attack Planner | Develops assessment hypotheses and plans. |
| Attacker | Exercises planned analysis within the assessment workflow. |
| Checker | Challenges candidate findings and checks their support. |
| Verification | Evaluates the evidence available for a finding. |
| Failure Analysis | Examines unsuccessful or inconclusive assessment paths. |
| Repair and Retest | Supports the repair and retest stage where available. |

The pipeline aims to distinguish a potential issue from a finding supported by evidence. Results depend on the supplied project, assessment coverage, and available evidence.

### 4. Security Command
A consolidated view for reviewing assessment outcomes, findings, severity information, evidence, and verification states.

### 5. Production Readiness
A separate assessment experience for reviewing engineering and operational readiness concerns. Review the actual findings and recommendations in the product; an assessment is not a guarantee of production safety.

### 6. Architectural Intelligence
A dedicated area for exploring architectural information made available by ARENA.

### 7. Executive Report
Review assessment results in a structured report and export reports where the export option is available.

### 8. Dependency Intelligence
Review dependency-related security information and advisory data surfaced by the platform.

### 9. Trust Center
A transparency-focused area bringing together relevant security information, including OpenVEX-related information and Dependency Intelligence.

### 10. Workspace and Usage
Workspace-related features include account access, workspace usage information, and management options available in the application.

---

## How to Use ARENA

1. Open the [ARENA web application](https://arena-seven-neon.vercel.app/).
2. Sign in or create an account.
3. Open the project workspace.
4. Upload a ZIP archive or connect GitHub.
5. For GitHub, select a repository, branch, and exact commit.
6. Start the security assessment.
7. Review results in Security Command and inspect available evidence and verification states.
8. Explore Production Readiness, Architectural Intelligence, Dependency Intelligence, and Trust Center.
9. Generate or export an Executive Report where available.

Only submit projects you own or are authorized to assess.

---

## Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | React, Vite, JavaScript |
| Backend API | Python, FastAPI, Uvicorn |
| AI integration | Groq API |
| ML and data processing | NumPy, scikit-learn |
| GitHub integration | GitHub authorization and repository APIs |
| Security utilities | Cryptography |
| Current persistence | SQLite |
| Deployment | Vercel (frontend), Render (backend) |

The repository's dependency manifests are the source of truth for current package versions.

---

## Run Locally

### Prerequisites
- Python compatible with the backend dependencies.
- Node.js and npm.
- Git.

### 1. Clone the repository

\`\`\`bash
git clone https://github.com/sai1234-do/ARENA.git
cd ARENA
\`\`\`

### 2. Set up the backend

\`\`\`bash
cd backend
python -m venv .venv
\`\`\`

**Windows PowerShell**

\`\`\`powershell
.\\.venv\\Scripts\\Activate.ps1
\`\`\`

**macOS / Linux**

\`\`\`bash
source .venv/bin/activate
\`\`\`

Install dependencies:

\`\`\`bash
python -m pip install -r requirements.txt
\`\`\`

Create a local `.env` file inside `backend` and configure the credentials required by the features you intend to run.

Example configuration template:

\`\`\`dotenv
GROQ_API_KEY=your_groq_api_key

ARENA_AUTH_SECRET=your_long_random_secret

ARENA_FRONTEND_URL=http://localhost:5173
ARENA_ALLOWED_ORIGINS=http://localhost:5173

GITHUB_CLIENT_ID=your_github_app_client_id
GITHUB_CLIENT_SECRET=your_github_app_client_secret
GITHUB_REDIRECT_URI=http://127.0.0.1:8000/arena/github/callback
ARENA_GITHUB_ENCRYPTION_KEY=your_fernet_compatible_key
ARENA_GITHUB_COOKIE_SECURE=false
ARENA_GITHUB_COOKIE_SAMESITE=lax
\`\`\`

Never commit `.env` files, API keys, GitHub secrets, encryption keys, authentication secrets, tokens, or user data.

Start the backend:

\`\`\`bash
python -m uvicorn main:app --reload --host 127.0.0.1 --port 8000
\`\`\`

API documentation:

`http://127.0.0.1:8000/docs`

### 3. Set up the frontend

Open a second terminal:

\`\`\`bash
cd frontend
npm install
npm run dev
\`\`\`

Vite will print the local frontend URL, normally:

`http://localhost:5173`

For production deployment, configure frontend and backend URLs, CORS origins, GitHub callback URLs, secure cookie settings, and secrets to match the deployed domains.

---

## Security and Responsible Use

- Assess only repositories and projects you own or are explicitly authorized to test.
- Treat assessment output as security guidance requiring appropriate engineering review.
- Review evidence and verification status before treating a candidate finding as confirmed.
- Keep credentials and secrets outside source control.
- Use HTTPS and secure cookie settings in production.
- Protect exported reports and uploaded source archives as sensitive project data.

ARENA is an evolving engineering platform and should not be treated as a replacement for a comprehensive professional security review.

---

## Development Status

ARENA is actively evolving. Current work includes strengthening deployment reliability, improving the persistence layer, and preparing the platform for broader use.

The current codebase uses SQLite-backed persistence in multiple backend modules. A move to MongoDB is a planned architecture change and should include a documented data model, migration, backup, and verification process. Existing local or deployment data should never be assumed to have migrated automatically.

---

## Project Links

- **Live Application:** https://arena-seven-neon.vercel.app/
- **GitHub Repository:** https://github.com/sai1234-do/ARENA

---

**ARENA — Autonomous Red-Team Evolution & Robustness Engine**

*Examine. Challenge. Verify.*  
*Strengthen what you build.*
