"""ARENA Engineering Intelligence: project maps, change impact, runtime drift and incident timelines.

All analysis is workspace-scoped and evidence-led. This module does not execute
uploaded code, modify source files, or claim live production telemetry.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, ConfigDict

from auth_routes import current_user
from assessment_store import get_assessment_for_workspace, list_assessments_for_workspace

router = APIRouter(prefix="/arena", tags=["Engineering Intelligence"])

BACKEND_DIR = Path(__file__).resolve().parent
WORKSPACE_DIR = BACKEND_DIR / "workspace"
PROJECTS_DIR = (WORKSPACE_DIR / "uploaded_projects").resolve()
DB_PATH = WORKSPACE_DIR / "engineering_intelligence.sqlite3"

IGNORED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build",
    ".next", ".nuxt", ".venv", "venv", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", "coverage", ".tox", "target",
}
IGNORED_FILES = {
    ".env", ".env.local", ".env.production", "id_rsa", "id_ed25519",
    "credentials", "secrets.json",
}
SOURCE_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".go",
    ".rs", ".php", ".rb", ".cs", ".cpp", ".c", ".h", ".hpp", ".sql",
    ".yaml", ".yml", ".toml", ".ini", ".json", ".md", ".sh", ".dockerfile",
}
MAX_INDEX_FILES = 5000
MAX_SOURCE_BYTES = 1_000_000
MAX_TOTAL_READ_BYTES = 24 * 1024 * 1024
MAX_DIFF_BYTES = 500_000
MAX_EVENTS = 5000
DECLARED_ONLY_SENTINEL = "__ARENA_DECLARED_ONLY__"


def _db() -> sqlite3.Connection:
    WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=20)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("""
        CREATE TABLE IF NOT EXISTS engineering_runs (
            run_id TEXT PRIMARY KEY,
            workspace_id TEXT NOT NULL,
            assessment_id TEXT NOT NULL,
            run_type TEXT NOT NULL,
            title TEXT NOT NULL,
            report_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    con.execute("""
        CREATE INDEX IF NOT EXISTS idx_engineering_runs_workspace
        ON engineering_runs(workspace_id, run_type, created_at DESC)
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS project_index_cache (
            workspace_id TEXT NOT NULL,
            assessment_id TEXT NOT NULL,
            project_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            index_json TEXT NOT NULL,
            indexed_at TEXT NOT NULL,
            PRIMARY KEY(workspace_id, assessment_id)
        )
    """)
    con.commit()
    return con


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _workspace(user: dict) -> str:
    value = str(user.get("workspace_id") or "").strip()
    if not value:
        raise HTTPException(status_code=403, detail="Your account has no active workspace.")
    return value


def _redact_sensitive_text(value: str) -> str:
    text = re.sub(
        r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|secret|authorization)\b(\s*[:=]\s*)(?:Bearer\s+)?([^\s,;]+)",
        lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]",
        value,
    )
    text = re.sub(
        r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}",
        "Bearer [REDACTED]",
        text,
    )
    text = re.sub(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        "[JWT REDACTED]",
        text,
    )
    return text


def _safe_text(value: Any, limit: int = 500) -> str:
    text = str(value or "")
    text = "".join(ch for ch in text if ch in "\t\n\r" or ord(ch) >= 32)
    return _redact_sensitive_text(text.strip())[:limit]


def _project_context(
    assessment_id: str,
    user: dict,
    *,
    require_completed: bool = True,
) -> tuple[dict, Path]:
    workspace_id = _workspace(user)
    detail = get_assessment_for_workspace(assessment_id, workspace_id)
    if not detail:
        raise HTTPException(
            status_code=404,
            detail="Project assessment was not found in this workspace.",
        )

    assessment = detail.get("assessment") or {}
    if require_completed and str(assessment.get("status") or "").upper() != "COMPLETED":
        raise HTTPException(
            status_code=409,
            detail="Engineering Intelligence requires a completed Security Command assessment.",
        )

    project_id = str((detail.get("project") or {}).get("project_id") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", project_id):
        raise HTTPException(
            status_code=409,
            detail="This assessment has no usable project source identity.",
        )

    candidate = (PROJECTS_DIR / project_id).resolve()
    try:
        candidate.relative_to(PROJECTS_DIR)
    except ValueError:
        raise HTTPException(status_code=400, detail="The project source path is invalid.") from None

    if not candidate.is_dir():
        raise HTTPException(
            status_code=410,
            detail="The uploaded project source is no longer available.",
        )

    return detail, candidate


def _is_dependency_manifest(filename: str) -> bool:
    name = filename.lower()
    return (
        name in {
            "package.json",
            "pyproject.toml",
            "pom.xml",
            "go.mod",
            "cargo.toml",
        }
        or (name.startswith("requirements") and name.endswith(".txt"))
    )


def _iter_project_files(root: Path):
    count = 0
    total = 0

    for current, dirs, filenames in os.walk(root, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if d not in IGNORED_DIRS and not (Path(current) / d).is_symlink()
        )

        for filename in sorted(filenames):
            path = Path(current) / filename
            lower_name = filename.lower()

            if path.is_symlink() or lower_name in IGNORED_FILES:
                continue

            if lower_name.startswith(".env") and lower_name != ".env.example":
                continue

            if (
                path.suffix.lower() not in SOURCE_SUFFIXES
                and lower_name not in {"dockerfile", "makefile", ".env.example"}
                and not _is_dependency_manifest(filename)
            ):
                continue

            try:
                size = path.stat().st_size
            except OSError:
                continue

            if size < 0 or size > MAX_SOURCE_BYTES or total + size > MAX_TOTAL_READ_BYTES:
                continue

            relative = path.relative_to(root).as_posix()
            yield relative, path, size

            count += 1
            total += size

            if count >= MAX_INDEX_FILES:
                return


PY_IMPORT_RE = re.compile(
    r"^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import|import\s+([A-Za-z_][\w.]*))",
    re.M,
)
JS_IMPORT_RE = re.compile(
    r"""(?:from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))"""
)
API_ROUTE_RE = re.compile(
    r"""@(?:app|router)\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]""",
    re.I,
)
SYMBOL_RE = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:def|class|function)\s+([A-Za-z_$][\w$]*)"
    r"|^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=",
    re.M,
)


def _module_key(path: str) -> str:
    return re.sub(r"\.(py|jsx?|tsx?|mjs|cjs)$", "", path).replace("/", ".").replace("\\", ".")


def _source_fingerprint(root: Path) -> str:
    digest = hashlib.sha256()

    for relative, path, size in _iter_project_files(root):
        try:
            stat = path.stat()
        except OSError:
            continue

        digest.update(relative.encode("utf-8", errors="replace"))
        digest.update(b"\0")
        digest.update(str(size).encode("ascii"))
        digest.update(b":")
        digest.update(str(stat.st_mtime_ns).encode("ascii"))
        digest.update(b"\n")

    return digest.hexdigest()


def _get_project_index(root: Path, detail: dict, workspace_id: str) -> dict:
    assessment_id = str((detail.get("assessment") or {}).get("assessment_id") or "")
    project_id = str((detail.get("project") or {}).get("project_id") or "")
    fingerprint = _source_fingerprint(root)

    con = _db()
    try:
        row = con.execute(
            """
            SELECT fingerprint,index_json
            FROM project_index_cache
            WHERE workspace_id=? AND assessment_id=?
            """,
            (workspace_id, assessment_id),
        ).fetchone()

        if row and row["fingerprint"] == fingerprint:
            try:
                return json.loads(row["index_json"])
            except (TypeError, ValueError):
                pass

        index = _build_project_index(root, detail)

        con.execute(
            """
            INSERT INTO project_index_cache
                (workspace_id,assessment_id,project_id,fingerprint,index_json,indexed_at)
            VALUES(?,?,?,?,?,?)
            ON CONFLICT(workspace_id,assessment_id) DO UPDATE SET
                project_id=excluded.project_id,
                fingerprint=excluded.fingerprint,
                index_json=excluded.index_json,
                indexed_at=excluded.indexed_at
            """,
            (
                workspace_id,
                assessment_id,
                project_id,
                fingerprint,
                json.dumps(index, ensure_ascii=False, separators=(",", ":")),
                _now(),
            ),
        )

        con.execute(
            """
            DELETE FROM project_index_cache
            WHERE workspace_id=? AND assessment_id NOT IN (
                SELECT assessment_id FROM project_index_cache
                WHERE workspace_id=? ORDER BY indexed_at DESC LIMIT 50
            )
            """,
            (workspace_id, workspace_id),
        )
        con.commit()
        return index
    finally:
        con.close()


def _build_project_index(root: Path, detail: dict) -> dict:
    files = []
    source_by_path: dict[str, str] = {}
    import_edges = []
    routes = []
    symbols = []
    manifests = []

    for relative, path, size in _iter_project_files(root):
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except (OSError, UnicodeError):
            continue

        lower = relative.lower()
        if any(token in Path(lower).name for token in (".pem", ".key", "secret", "credential")):
            continue

        source_by_path[relative] = source
        files.append({
            "path": relative,
            "extension": path.suffix.lower() or path.name.lower(),
            "bytes": size,
        })

        if _is_dependency_manifest(path.name):
            manifests.append(relative)

        imports = []
        if path.suffix.lower() == ".py":
            imports = [a or b for a, b in PY_IMPORT_RE.findall(source)]
        elif path.suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            imports = [a or b for a, b in JS_IMPORT_RE.findall(source)]

        for imported in imports[:300]:
            import_edges.append({"source": relative, "import": imported})

        for match in API_ROUTE_RE.finditer(source):
            routes.append({
                "file": relative,
                "method": match.group(1).upper(),
                "path": match.group(2),
            })

        for match in SYMBOL_RE.finditer(source):
            symbols.append({
                "file": relative,
                "name": match.group(1) or match.group(2),
            })

    paths = set(source_by_path)
    reverse = defaultdict(set)

    for edge in import_edges:
        target = edge["import"].lstrip(".")
        target_path = target.replace(".", "/")

        for candidate in paths:
            stem = re.sub(r"\.(py|jsx?|tsx?|mjs|cjs)$", "", candidate)
            if stem == target_path or stem.endswith("/" + target_path):
                reverse[candidate].add(edge["source"])

    extensions = Counter(
        Path(item["path"]).suffix.lower() or "[no extension]"
        for item in files
    )

    entry_names = {
        "main.py", "app.py", "server.py", "index.js", "index.ts",
        "main.jsx", "main.tsx", "manage.py",
    }
    entrypoints = [
        item["path"] for item in files
        if Path(item["path"]).name.lower() in entry_names
    ]

    test_files = [
        item["path"] for item in files
        if re.search(
            r"(^|/)(tests?|__tests__)(/|$)|(^|/)test_[^/]+",
            item["path"],
            re.I,
        )
    ]

    config_names = {
        "dockerfile", "docker-compose.yml", "docker-compose.yaml",
        "pyproject.toml", "package.json", "requirements.txt",
        ".env.example", "settings.py", "config.py",
    }
    config_files = [
        item["path"] for item in files
        if Path(item["path"]).name.lower() in config_names
        or _is_dependency_manifest(Path(item["path"]).name)
    ]

    return {
        "assessment_id": (detail.get("assessment") or {}).get("assessment_id"),
        "project_id": (detail.get("project") or {}).get("project_id"),
        "project_name": (detail.get("project") or {}).get("filename") or "Project",
        "generated_at": _now(),
        "limits": {
            "max_files": MAX_INDEX_FILES,
            "max_total_source_bytes": MAX_TOTAL_READ_BYTES,
        },
        "summary": {
            "files_indexed": len(files),
            "symbols_found": len(symbols),
            "api_routes_found": len(routes),
            "import_edges_found": len(import_edges),
            "test_files": len(test_files),
            "entrypoints": entrypoints[:100],
        },
        "file_types": dict(extensions.most_common(20)),
        "files": files[:MAX_INDEX_FILES],
        "imports": import_edges[:10000],
        "dependents": {
            path: sorted(values)[:100]
            for path, values in reverse.items()
        },
        "routes": routes[:2000],
        "symbols": symbols[:5000],
        "test_files": test_files[:500],
        "config_files": config_files[:500],
        "dependency_manifests": manifests[:100],
    }


def _save_run(
    workspace_id: str,
    assessment_id: str,
    run_type: str,
    title: str,
    report: dict,
) -> str:
    run_id = str(uuid.uuid4())
    con = _db()
    try:
        con.execute(
            """
            INSERT INTO engineering_runs
                (run_id,workspace_id,assessment_id,run_type,title,report_json,created_at)
            VALUES(?,?,?,?,?,?,?)
            """,
            (
                run_id,
                workspace_id,
                assessment_id,
                run_type,
                title[:160],
                json.dumps(report, ensure_ascii=False, separators=(",", ":")),
                _now(),
            ),
        )
        con.execute(
            """
            DELETE FROM engineering_runs
            WHERE workspace_id=? AND run_type=? AND run_id NOT IN (
                SELECT run_id FROM engineering_runs
                WHERE workspace_id=? AND run_type=?
                ORDER BY created_at DESC LIMIT 50
            )
            """,
            (workspace_id, run_type, workspace_id, run_type),
        )
        con.commit()
    finally:
        con.close()

    return run_id


def _list_runs(workspace_id: str, run_type: str, limit: int = 50) -> list[dict]:
    con = _db()
    try:
        rows = con.execute(
            """
            SELECT run_id, assessment_id, title, created_at, report_json
            FROM engineering_runs
            WHERE workspace_id=? AND run_type=?
            ORDER BY created_at DESC LIMIT ?
            """,
            (workspace_id, run_type, max(1, min(int(limit), 100))),
        ).fetchall()
    finally:
        con.close()

    result = []
    for row in rows:
        try:
            report = json.loads(row["report_json"])
        except (TypeError, ValueError):
            report = {}

        result.append({
            "run_id": row["run_id"],
            "assessment_id": row["assessment_id"],
            "run_type": run_type,
            "title": row["title"],
            "created_at": row["created_at"],
            "summary": report.get("summary") or report.get("decision") or {},
        })

    return result


class ChangeAnalysisInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assessment_id: str = Field(min_length=1, max_length=80)
    diff: str = Field(min_length=1, max_length=MAX_DIFF_BYTES)
    base_ref: str = Field(default="base", max_length=120)
    head_ref: str = Field(default="candidate", max_length=120)


class PullRequestInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pull_number: int = Field(ge=1, le=2_147_483_647, strict=True)


class RuntimeCompareInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assessment_id: str = Field(min_length=1, max_length=80)
    baseline: dict[str, Any]
    runtime: dict[str, Any]


class IncidentEventInput(BaseModel):
    model_config = ConfigDict(extra="ignore")
    timestamp: str = Field(min_length=1, max_length=80)
    source: str = Field(default="unknown", max_length=120)
    event_type: str = Field(default="event", max_length=120)
    severity: str = Field(default="INFO", max_length=30)
    message: str = Field(min_length=1, max_length=1000)
    correlation_id: str | None = Field(default=None, max_length=160)
    actor: str | None = Field(default=None, max_length=160)
    resource: str | None = Field(default=None, max_length=300)
    evidence_ref: str | None = Field(default=None, max_length=500)


class IncidentReplayInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assessment_id: str = Field(min_length=1, max_length=80)
    title: str = Field(default="Incident replay", max_length=160)
    events: list[IncidentEventInput] = Field(min_length=1, max_length=MAX_EVENTS)


def _parse_unified_diff(diff: str) -> list[dict]:
    if len(diff.encode("utf-8", errors="replace")) > MAX_DIFF_BYTES:
        raise HTTPException(status_code=413, detail="Diff exceeds the 500 KB analysis limit.")

    changes = []
    current = None
    pending_path = None
    in_hunk = False

    def safe_path(value: str) -> str:
        path = value.strip()
        if path.startswith(("a/", "b/")):
            path = path[2:]

        if (
            not path
            or path == "/dev/null"
            or path.startswith("/")
            or "\\" in path
            or re.match(r"^[A-Za-z]:", path)
            or ".." in path.split("/")
            or any(ord(ch) < 32 for ch in path)
        ):
            raise HTTPException(status_code=422, detail="Diff contains an unsafe file path.")

        return path

    for line in diff.splitlines():
        if line.startswith("diff --git "):
            current = None
            pending_path = None
            in_hunk = False
            match = re.match(r"^diff --git a/(.+) b/(.+)$", line)
            if match:
                old_path, new_path = match.groups()
                pending_path = new_path if new_path != "/dev/null" else old_path

        elif not in_hunk and line.startswith("--- "):
            old_path = line[4:].strip()
            if old_path.startswith("a/"):
                pending_path = old_path[2:]

        elif not in_hunk and line.startswith("+++ "):
            raw_path = line[4:].strip()
            if raw_path == "/dev/null":
                raw_path = pending_path or ""

            path = safe_path(raw_path)
            if current is None or current.get("path") != path:
                current = {
                    "path": path,
                    "added": 0,
                    "deleted": 0,
                    "symbols": [],
                    "security_sensitive": False,
                }
                changes.append(current)

        elif line.startswith("@@"):
            in_hunk = True

        elif in_hunk and current is not None and line.startswith("+"):
            current["added"] += 1
            text = line[1:]
            for match in SYMBOL_RE.finditer(text + "\n"):
                current["symbols"].append(match.group(1) or match.group(2))

            if re.search(
                r"\b(auth|permission|authorize|jwt|token|password|secret|sql|query|eval|exec|subprocess|upload|path|cors|crypto|sanitize|validate)\b",
                text,
                re.I,
            ):
                current["security_sensitive"] = True

        elif in_hunk and current is not None and line.startswith("-"):
            current["deleted"] += 1
            if re.search(
                r"\b(auth|permission|authorize|jwt|token|password|secret|sql|query|eval|exec|subprocess|upload|path|cors|crypto|sanitize|validate)\b",
                line[1:],
                re.I,
            ):
                current["security_sensitive"] = True

    dedup = {}
    for item in changes:
        old = dedup.get(item["path"])
        if old:
            old["added"] += item["added"]
            old["deleted"] += item["deleted"]
            old["symbols"] = list(dict.fromkeys(old["symbols"] + item["symbols"]))
            old["security_sensitive"] = old["security_sensitive"] or item["security_sensitive"]
        else:
            dedup[item["path"]] = item

    return list(dedup.values())


def _change_report(index: dict, changes: list[dict], base_ref: str, head_ref: str) -> dict:
    known = {item["path"] for item in index.get("files", [])}
    dependents = index.get("dependents") or {}
    changed_paths = {item["path"] for item in changes}

    impacted = set(changed_paths)
    for path in changed_paths:
        impacted.update(dependents.get(path, []))

    changed_count = len(changes)
    sensitive_count = sum(1 for item in changes if item["security_sensitive"])
    fanout = max(
        (len(dependents.get(path, [])) for path in changed_paths),
        default=0,
    )

    if sensitive_count or fanout >= 8 or changed_count >= 20:
        risk = "HIGH"
    elif changed_count >= 6 or fanout >= 3:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    unknown = sorted(path for path in changed_paths if path not in known)
    targeted_tests = []
    test_files = index.get("test_files") or []

    for path in sorted(impacted):
        stem = Path(path).stem.lower()
        matches = [
            test for test in test_files
            if stem and stem in Path(test).stem.lower()
        ]
        targeted_tests.extend(matches[:10])

    if not targeted_tests and test_files:
        targeted_tests = test_files[:10]

    return {
        "summary": {
            "risk": risk,
            "files_changed": changed_count,
            "lines_added": sum(item["added"] for item in changes),
            "lines_deleted": sum(item["deleted"] for item in changes),
            "security_sensitive_files": sensitive_count,
            "affected_modules": len(impacted),
            "max_import_fanout": fanout,
            "known_changed_files": len(changed_paths) - len(unknown),
            "unmatched_changed_files": len(unknown),
        },
        "refs": {"base": base_ref, "candidate": head_ref},
        "changes": changes[:500],
        "affected_modules": sorted(impacted)[:500],
        "unmatched_files": unknown[:200],
        "targeted_tests": list(dict.fromkeys(targeted_tests))[:100],
        "risk_factors": [
            *(
                [f"{sensitive_count} changed file(s) contain security-sensitive code patterns."]
                if sensitive_count else []
            ),
            *(
                [f"Changed module import fan-out reaches {fanout} dependent file(s)."]
                if fanout else []
            ),
            *(
                [f"{len(unknown)} changed file(s) were not present in the indexed baseline snapshot."]
                if unknown else []
            ),
        ],
        "interpretation": (
            "This is a static change-impact estimate from the supplied diff and indexed "
            "source map. It is not a proof of exploitability or a substitute for running tests."
        ),
        "confidence": "MEDIUM" if changed_count and not unknown else "LOW",
    }


def _safe_snapshot_map(value: Any, field: str) -> dict[str, str]:
    if value is None:
        return {}

    if not isinstance(value, dict) or len(value) > 1000:
        raise HTTPException(
            status_code=422,
            detail=f"{field} must be an object with at most 1,000 entries.",
        )

    result = {}
    for key, item in value.items():
        name = _safe_text(key, 160)
        if not name:
            continue

        try:
            raw = json.dumps(item, sort_keys=True, default=str, ensure_ascii=False)
        except (TypeError, ValueError, RecursionError):
            raise HTTPException(
                status_code=422,
                detail=f"{field} contains a value that cannot be normalized.",
            ) from None

        if len(raw) > 2000:
            raise HTTPException(
                status_code=422,
                detail=f"{field} contains an oversized value.",
            )

        declared_only = (
            field in {"baseline.environment", "baseline.services"}
            and item is None
        )
        result[name] = (
            DECLARED_ONLY_SENTINEL
            if declared_only
            else hashlib.sha256(raw.encode("utf-8")).hexdigest()
        )

    return result


def _safe_snapshot_set(value: Any, field: str) -> set[str]:
    if value is None:
        return set()

    if not isinstance(value, list) or len(value) > 2000:
        raise HTTPException(
            status_code=422,
            detail=f"{field} must be an array with at most 2,000 entries.",
        )

    return {
        _safe_text(item, 300)
        for item in value
        if _safe_text(item, 300)
    }


def _derive_runtime_baseline(root: Path, detail: dict, workspace_id: str) -> dict:
    index = _get_project_index(root, detail, workspace_id)

    environment = {}
    dependencies = {}
    services = set()
    exposed_ports = set()
    source_files = []

    env_example = root / ".env.example"
    if env_example.is_file() and not env_example.is_symlink():
        try:
            for line in env_example.read_text(
                encoding="utf-8",
                errors="replace",
            ).splitlines()[:2000]:
                match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
                if match:
                    environment[match.group(1)] = None

            if environment:
                source_files.append(".env.example")
        except OSError:
            pass

    for relative in index.get("dependency_manifests", []):
        path = (root / relative).resolve()

        try:
            path.relative_to(root.resolve())
        except ValueError:
            continue

        if not path.is_file() or path.is_symlink():
            continue

        try:
            filename = path.name.lower()

            if filename == "package.json":
                data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(data, dict):
                    for group in (
                        "dependencies",
                        "devDependencies",
                        "peerDependencies",
                    ):
                        values = data.get(group) or {}
                        if isinstance(values, dict):
                            for name, version in values.items():
                                if len(dependencies) < 2000:
                                    dependencies[str(name)[:200]] = str(version)[:120]
                    source_files.append(relative)

            elif filename.startswith("requirements") and filename.endswith(".txt"):
                for line in path.read_text(
                    encoding="utf-8",
                    errors="replace",
                ).splitlines()[:5000]:
                    clean = line.split("#", 1)[0].strip()
                    match = re.match(
                        r"^([A-Za-z0-9_.-]+)\s*(?:===|==|~=|!=|>=|<=|>|<)\s*([^\s;]+)",
                        clean,
                    )
                    if match and len(dependencies) < 2000:
                        dependencies[match.group(1)[:200]] = match.group(2)[:120]

                    # Include unpinned requirements as declared dependencies too.
                    elif clean and not clean.startswith(("-", "git+", "http:", "https:")):
                        unpinned = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?$", clean)
                        if unpinned and len(dependencies) < 2000:
                            dependencies.setdefault(unpinned.group(1)[:200], "declared")

                source_files.append(relative)

        except (OSError, ValueError, TypeError):
            continue

    for file_item in index.get("files", []):
        relative = str(file_item.get("path") or "")
        filename = Path(relative).name.lower()

        if filename == "dockerfile":
            dockerfile = root / relative
            try:
                for line in dockerfile.read_text(
                    encoding="utf-8",
                    errors="replace",
                ).splitlines()[:2000]:
                    match = re.match(r"^\s*EXPOSE\s+(.+)$", line, re.I)
                    if match:
                        for port in re.findall(r"\b\d{1,5}\b", match.group(1)):
                            if 1 <= int(port) <= 65535:
                                exposed_ports.add(str(int(port)))

                source_files.append(relative)
            except OSError:
                pass

        if filename in {"docker-compose.yml", "docker-compose.yaml"}:
            compose = root / relative
            try:
                content = compose.read_text(
                    encoding="utf-8",
                    errors="replace",
                )[:500_000]

                in_services = False
                for line in content.splitlines():
                    if re.match(r"^services\s*:\s*$", line):
                        in_services = True
                        continue

                    if in_services:
                        if line and not line.startswith((" ", "\t", "#")):
                            in_services = False
                            continue

                        service = re.match(
                            r"^\s{2}([A-Za-z0-9_-]+)\s*:\s*$",
                            line,
                        )
                        if service:
                            services.add(service.group(1))

                    port_line = line.strip().lstrip("-").strip().strip("'\"")
                    port_match = re.match(
                        r"^(?:(?:\d{1,3}\.){3}\d{1,3}:)?"
                        r"(?:(\d{1,5})(?:-\d{1,5})?:)?(\d{1,5})",
                        port_line,
                    )
                    if port_match:
                        host_port = port_match.group(1) or port_match.group(2)
                        if host_port and 1 <= int(host_port) <= 65535:
                            exposed_ports.add(str(int(host_port)))

                source_files.append(relative)
            except OSError:
                pass

    return {
        "environment": environment,
        "dependencies": dependencies,
        "routes": sorted({
            f"{route['method']} {route['path']}"
            for route in index.get("routes", [])
        })[:2000],
        # A null value means the service is declared, not that its runtime
        # status or configuration is known.
        "services": {
            name: None
            for name in sorted(services)[:500]
        },
        "exposed_ports": sorted(
            exposed_ports,
            key=lambda item: int(item),
        )[:500],
        "source_files": list(dict.fromkeys(source_files))[:100],
        "note": (
            "Environment values are not read. Null values mean only that a variable "
            "is declared in .env.example; service null values mean declared services "
            "only. Runtime values are never stored."
        ),
    }


def _runtime_report(baseline: dict, runtime: dict) -> dict:
    allowed_maps = ("environment", "dependencies", "services")
    allowed_sets = ("routes", "exposed_ports")

    drift = []
    severity_counts = Counter()

    for field in allowed_maps:
        before = _safe_snapshot_map(baseline.get(field), f"baseline.{field}")
        after = _safe_snapshot_map(runtime.get(field), f"runtime.{field}")

        for key in sorted(set(before) | set(after)):
            if key not in before:
                severity = (
                    "HIGH"
                    if field == "environment"
                    and re.search(r"(AUTH|SECRET|TOKEN|DEBUG|CORS|TLS|KEY)", key, re.I)
                    else "MEDIUM"
                )
                drift.append({
                    "area": field,
                    "key": key,
                    "change": "ADDED",
                    "severity": severity,
                    "values_redacted": True,
                })

            elif key not in after:
                severity = (
                    "HIGH"
                    if field == "environment"
                    and re.search(r"(AUTH|SECRET|TOKEN|TLS|KEY)", key, re.I)
                    else "MEDIUM"
                )
                drift.append({
                    "area": field,
                    "key": key,
                    "change": "MISSING_AT_RUNTIME",
                    "severity": severity,
                    "values_redacted": True,
                })

            elif before[key] != after[key] and not (
                field in {"environment", "services"}
                and before[key] == DECLARED_ONLY_SENTINEL
            ):
                severity = (
                    "HIGH"
                    if field == "environment"
                    and re.search(r"(AUTH|SECRET|TOKEN|DEBUG|CORS|TLS|KEY)", key, re.I)
                    else "MEDIUM"
                )
                drift.append({
                    "area": field,
                    "key": key,
                    "change": "VALUE_CHANGED",
                    "severity": severity,
                    "values_redacted": True,
                })

    for field in allowed_sets:
        before = _safe_snapshot_set(baseline.get(field), f"baseline.{field}")
        after = _safe_snapshot_set(runtime.get(field), f"runtime.{field}")

        for key in sorted(after - before):
            drift.append({
                "area": field,
                "key": key,
                "change": "ADDED_AT_RUNTIME",
                "severity": "MEDIUM",
                "values_redacted": True,
            })

        for key in sorted(before - after):
            drift.append({
                "area": field,
                "key": key,
                "change": "MISSING_AT_RUNTIME",
                "severity": "LOW",
                "values_redacted": True,
            })

    for item in drift:
        severity_counts[item["severity"]] += 1

    risk = (
        "HIGH" if severity_counts["HIGH"]
        else "MEDIUM" if severity_counts["MEDIUM"]
        else "LOW" if drift
        else "NO_DRIFT_DETECTED"
    )

    return {
        "summary": {
            "risk": risk,
            "drift_items": len(drift),
            "severity_counts": {
                key: severity_counts[key]
                for key in ("HIGH", "MEDIUM", "LOW")
            },
        },
        "drift": drift[:3000],
        "interpretation": (
            "Compares two user-supplied snapshots. ARENA does not connect to or "
            "continuously monitor your production environment in this prototype."
        ),
        "values_redacted": True,
    }


def _event_timestamp(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"

    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


def _incident_report(title: str, events: list[IncidentEventInput]) -> dict:
    normalized = []

    for index, event in enumerate(events):
        try:
            when = _event_timestamp(event.timestamp)
        except (ValueError, TypeError, OverflowError):
            raise HTTPException(
                status_code=422,
                detail=f"Event {index + 1} has an invalid ISO-8601 timestamp.",
            ) from None

        severity_value = _safe_text(event.severity, 30).upper()
        if severity_value not in {
            "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "WARNING",
        }:
            severity_value = "INFO"

        normalized.append({
            "timestamp": when.isoformat(),
            "source": _safe_text(event.source, 120) or "unknown",
            "event_type": _safe_text(event.event_type, 120) or "event",
            "severity": severity_value,
            "message": _safe_text(event.message, 1000),
            "correlation_id": _safe_text(event.correlation_id, 160) or None,
            "actor": _safe_text(event.actor, 160) or None,
            "resource": _safe_text(event.resource, 300) or None,
            "evidence_ref": _safe_text(event.evidence_ref, 500) or None,
            "sequence": index,
        })

    normalized.sort(key=lambda item: (item["timestamp"], item["sequence"]))
    counts = Counter(item["severity"] for item in normalized)
    grouped = defaultdict(list)

    for item in normalized:
        key = item["correlation_id"] or item["actor"] or item["resource"]
        if key:
            grouped[key].append(item)

    patterns = []

    auth_failures = [
        item for item in normalized
        if re.search(
            r"(login|auth|credential).*(fail|denied)|(fail|denied).*(login|auth)",
            (item["event_type"] + " " + item["message"]).lower(),
        )
    ]
    if len(auth_failures) >= 5:
        patterns.append({
            "pattern": "Repeated authentication failures",
            "events": len(auth_failures),
            "confidence": "MEDIUM",
            "note": (
                "Repeated failures may indicate brute-force activity, but legitimate "
                "user errors must also be considered."
            ),
        })

    privilege_events = [
        item for item in normalized
        if re.search(
            r"(privilege|role|permission|policy).*(change|grant|escalat)",
            (item["event_type"] + " " + item["message"]).lower(),
        )
    ]
    if privilege_events:
        patterns.append({
            "pattern": "Privilege or permission change activity",
            "events": len(privilege_events),
            "confidence": "LOW",
            "note": (
                "Review surrounding access events and approval records before "
                "attributing malicious intent."
            ),
        })

    exfil_events = [
        item for item in normalized
        if re.search(
            r"(egress|export|download|transfer|exfil)",
            (item["event_type"] + " " + item["message"]).lower(),
        )
    ]
    if exfil_events:
        patterns.append({
            "pattern": "Data movement activity",
            "events": len(exfil_events),
            "confidence": "LOW",
            "note": (
                "Validate destination, volume and business justification using "
                "the referenced telemetry."
            ),
        })

    return {
        "title": _safe_text(title, 160) or "Incident replay",
        "summary": {
            "events": len(normalized),
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "medium": counts["MEDIUM"],
            "correlation_groups": len(grouped),
            "time_start": normalized[0]["timestamp"],
            "time_end": normalized[-1]["timestamp"],
        },
        "timeline": normalized,
        "correlation_groups": [
            {
                "key": key,
                "event_count": len(value),
                "first_seen": value[0]["timestamp"],
                "last_seen": value[-1]["timestamp"],
            }
            for key, value in sorted(
                grouped.items(),
                key=lambda pair: pair[1][0]["timestamp"],
            )
        ][:500],
        "patterns": patterns,
        "interpretation": (
            "Timeline reconstruction and pattern hints are based only on supplied "
            "events. They are hypotheses, not confirmed root causes."
        ),
    }


@router.get("/engineering-intelligence/projects")
def list_intelligence_projects(user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    items = []

    for record in list_assessments_for_workspace(workspace_id, limit=100):
        if str(record.get("status") or "").upper() != "COMPLETED":
            continue

        detail = get_assessment_for_workspace(record["assessment_id"], workspace_id)
        if not detail:
            continue

        project_id = str((detail.get("project") or {}).get("project_id") or "")
        source = (PROJECTS_DIR / project_id).resolve()

        try:
            source.relative_to(PROJECTS_DIR)
        except ValueError:
            continue

        if source.is_dir():
            items.append({
                "assessment_id": record["assessment_id"],
                "project_id": project_id,
                "filename": (
                    (detail.get("project") or {}).get("filename")
                    or record.get("filename")
                    or "Project"
                ),
                "files_extracted": (
                    (detail.get("project") or {}).get("files_extracted")
                    or record.get("files_extracted")
                    or 0
                ),
                "completed_at": record.get("completed_at") or record.get("created_at"),
            })

    return {"projects": items, "count": len(items)}


@router.get("/engineering-intelligence/projects/{assessment_id}/map")
def get_project_intelligence_map(
    assessment_id: str,
    user: dict = Depends(current_user),
):
    detail, root = _project_context(assessment_id, user)
    return _get_project_index(root, detail, _workspace(user))


@router.post("/changeverse/analyze")
def analyze_change(body: ChangeAnalysisInput, user: dict = Depends(current_user)):
    detail, root = _project_context(body.assessment_id, user)
    index = _get_project_index(root, detail, _workspace(user))
    changes = _parse_unified_diff(body.diff)

    if not changes:
        raise HTTPException(
            status_code=422,
            detail="No changed files were found. Supply a valid unified diff.",
        )

    report = _change_report(index, changes, body.base_ref, body.head_ref)
    report["project"] = {
        "assessment_id": body.assessment_id,
        "project_id": index["project_id"],
        "filename": index["project_name"],
    }
    report["generated_at"] = _now()
    report["run_id"] = _save_run(
        _workspace(user),
        body.assessment_id,
        "CHANGEVERSE",
        f"{body.base_ref} → {body.head_ref}",
        report,
    )
    return report


@router.post("/changeverse/github-pr/{assessment_id}")
def analyze_github_pull_request(
    assessment_id: str,
    body: PullRequestInput,
    request: Request,
    user: dict = Depends(current_user),
):
    detail, root = _project_context(assessment_id, user)
    number = body.pull_number

    try:
        from github_integration.storage import get_assessment_source
        source = get_assessment_source(assessment_id)

        if not source:
            raise HTTPException(
                status_code=409,
                detail="This assessment is not linked to a pinned GitHub repository.",
            )

        owner = str(source.get("owner") or "")
        repo = str(source.get("repo") or "")
        if not owner or not repo:
            raise HTTPException(
                status_code=409,
                detail="Pinned GitHub repository metadata is incomplete.",
            )

        from github_integration.security import load_github_connection
        from github_integration.client import github_request

        import urllib.parse

        token, _session = load_github_connection(request)
        encoded_owner = urllib.parse.quote(owner, safe="")
        encoded_repo = urllib.parse.quote(repo, safe="")

        pr, _ = github_request(
            token,
            "GET",
            f"/repos/{encoded_owner}/{encoded_repo}/pulls/{number}",
        )

        base_sha = str(((pr or {}).get("base") or {}).get("sha") or "")
        head_sha = str(((pr or {}).get("head") or {}).get("sha") or "")

        if not (
            re.fullmatch(r"[a-fA-F0-9]{40}", base_sha)
            and re.fullmatch(r"[a-fA-F0-9]{40}", head_sha)
        ):
            raise HTTPException(
                status_code=502,
                detail="GitHub returned incomplete pull request commit metadata.",
            )

        comparison, _ = github_request(
            token,
            "GET",
            f"/repos/{encoded_owner}/{encoded_repo}/compare/{base_sha}...{head_sha}",
        )

        files = (comparison or {}).get("files") or []
        if not isinstance(files, list) or len(files) > 300:
            raise HTTPException(
                status_code=413,
                detail="Pull request contains too many changed files for this analysis.",
            )

        diff_parts = []
        for item in files:
            patch = item.get("patch") if isinstance(item, dict) else None
            filename = item.get("filename") if isinstance(item, dict) else None

            if not patch:
                continue

            filename = _safe_text(filename, 500)
            if (
                not filename
                or filename.startswith("/")
                or "\\" in filename
                or ".." in filename.split("/")
                or any(ord(ch) < 32 for ch in filename)
            ):
                raise HTTPException(
                    status_code=422,
                    detail="GitHub returned an unsafe changed-file path.",
                )

            diff_parts.append(
                f"diff --git a/{filename} b/{filename}\n"
                f"--- a/{filename}\n+++ b/{filename}\n{patch}"
            )

        diff = "\n".join(diff_parts)
        if not diff:
            raise HTTPException(
                status_code=422,
                detail=(
                    "GitHub did not provide text patches for this pull request. "
                    "Binary-only or very large changes cannot be analyzed."
                ),
            )

        if len(diff.encode("utf-8", errors="replace")) > MAX_DIFF_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Pull request diff exceeds ARENA's 500 KB analysis limit.",
            )

        index = _get_project_index(root, detail, _workspace(user))
        changes = _parse_unified_diff(diff)
        report = _change_report(index, changes, base_sha, head_sha)

        pinned_assessment_sha = str(source.get("commit_sha") or "").strip().lower()
        baseline_matches = bool(
            pinned_assessment_sha
            and pinned_assessment_sha == base_sha.lower()
        )

        report["baseline_alignment"] = {
            "assessment_commit": pinned_assessment_sha or None,
            "pull_request_base_commit": base_sha,
            "matches": baseline_matches,
        }

        if not baseline_matches:
            report["confidence"] = "LOW"
            report["risk_factors"].append(
                "The indexed assessment snapshot does not match the pull request "
                "base commit; impact estimates may be incomplete."
            )

        report["project"] = {
            "assessment_id": assessment_id,
            "project_id": index["project_id"],
            "filename": index["project_name"],
        }
        report["pull_request"] = {
            "number": number,
            "title": _safe_text((pr or {}).get("title"), 300),
            "url": (pr or {}).get("html_url"),
            "state": (pr or {}).get("state"),
        }
        report["generated_at"] = _now()
        report["run_id"] = _save_run(
            _workspace(user),
            assessment_id,
            "CHANGEVERSE",
            f"PR #{number}: {report['pull_request']['title']}",
            report,
        )
        return report

    except HTTPException:
        raise
    except Exception as exc:
        if exc.__class__.__name__ == "GitHubAPIError":
            status = getattr(exc, "status_code", 502)
            if not isinstance(status, int) or status < 400 or status > 599:
                status = 502

            detail_message = _safe_text(getattr(exc, "message", ""), 240)
            raise HTTPException(
                status_code=status,
                detail=detail_message or "GitHub could not provide this pull request.",
            ) from None

        raise HTTPException(
            status_code=502,
            detail=(
                "Could not retrieve and analyze this GitHub pull request. "
                "Check GitHub access and retry."
            ),
        ) from exc


@router.get("/engineering-intelligence/runs/{run_id}")
def get_intelligence_run(run_id: str, user: dict = Depends(current_user)):
    con = _db()
    try:
        row = con.execute(
            """
            SELECT run_id,assessment_id,run_type,title,report_json,created_at
            FROM engineering_runs
            WHERE run_id=? AND workspace_id=?
            """,
            (run_id, _workspace(user)),
        ).fetchone()
    finally:
        con.close()

    if not row:
        raise HTTPException(
            status_code=404,
            detail="Saved intelligence report was not found in this workspace.",
        )

    try:
        report = json.loads(row["report_json"])
    except (TypeError, ValueError):
        raise HTTPException(
            status_code=500,
            detail="Saved intelligence report could not be read.",
        ) from None

    return {
        "run_id": row["run_id"],
        "assessment_id": row["assessment_id"],
        "run_type": row["run_type"],
        "title": row["title"],
        "created_at": row["created_at"],
        "report": report,
    }


@router.get("/changeverse/runs")
def list_change_runs(
    user: dict = Depends(current_user),
    limit: int = 30,
):
    return {"runs": _list_runs(_workspace(user), "CHANGEVERSE", limit)}


@router.get("/runtime-shadow/baseline/{assessment_id}")
def get_runtime_baseline(
    assessment_id: str,
    user: dict = Depends(current_user),
):
    detail, root = _project_context(assessment_id, user)
    baseline = _derive_runtime_baseline(root, detail, _workspace(user))

    return {
        "baseline": baseline,
        "project": {
            "assessment_id": assessment_id,
            "project_id": (detail.get("project") or {}).get("project_id"),
            "filename": (detail.get("project") or {}).get("filename"),
        },
        "generated_at": _now(),
    }


@router.post("/runtime-shadow/compare")
def compare_runtime_snapshots(
    body: RuntimeCompareInput,
    user: dict = Depends(current_user),
):
    detail, _root = _project_context(body.assessment_id, user)

    # Reject malformed top-level fields with a readable API response.
    for field in ("environment", "dependencies", "services"):
        for snapshot_name, snapshot in (
            ("baseline", body.baseline),
            ("runtime", body.runtime),
        ):
            value = snapshot.get(field)
            if value is not None and (
                not isinstance(value, dict) or len(value) > 1000
            ):
                raise HTTPException(
                    status_code=422,
                    detail=f"{snapshot_name}.{field} must be an object with at most 1,000 entries.",
                )

    for field in ("routes", "exposed_ports"):
        for snapshot_name, snapshot in (
            ("baseline", body.baseline),
            ("runtime", body.runtime),
        ):
            value = snapshot.get(field)
            if value is not None and (
                not isinstance(value, list) or len(value) > 2000
            ):
                raise HTTPException(
                    status_code=422,
                    detail=f"{snapshot_name}.{field} must be an array with at most 2,000 entries.",
                )

    report = _runtime_report(body.baseline, body.runtime)
    report["project"] = {
        "assessment_id": body.assessment_id,
        "project_id": (detail.get("project") or {}).get("project_id"),
        "filename": (detail.get("project") or {}).get("filename"),
    }
    report["generated_at"] = _now()
    report["run_id"] = _save_run(
        _workspace(user),
        body.assessment_id,
        "RUNTIME_SHADOW",
        "Runtime snapshot comparison",
        report,
    )
    return report


@router.get("/runtime-shadow/runs")
def list_runtime_runs(
    user: dict = Depends(current_user),
    limit: int = 30,
):
    return {"runs": _list_runs(_workspace(user), "RUNTIME_SHADOW", limit)}


@router.post("/incident-replay/analyze")
def replay_incident(
    body: IncidentReplayInput,
    user: dict = Depends(current_user),
):
    detail, _root = _project_context(body.assessment_id, user)
    report = _incident_report(body.title, body.events)

    report["project"] = {
        "assessment_id": body.assessment_id,
        "project_id": (detail.get("project") or {}).get("project_id"),
        "filename": (detail.get("project") or {}).get("filename"),
    }
    report["generated_at"] = _now()
    report["run_id"] = _save_run(
        _workspace(user),
        body.assessment_id,
        "INCIDENT_REPLAY",
        body.title,
        report,
    )
    return report


@router.get("/incident-replay/runs")
def list_incident_runs(
    user: dict = Depends(current_user),
    limit: int = 30,
):
    return {"runs": _list_runs(_workspace(user), "INCIDENT_REPLAY", limit)}