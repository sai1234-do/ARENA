"""Workspace-scoped Executive Security Report aggregation.

Combines completed project assessments and separately user-linked Dependency
and Release Intelligence reports. Associations use exact persisted project or
pinned GitHub identity; filenames and repository names are never guessed.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from auth_routes import current_user
from assessment_store import (
    get_assessment_for_workspace,
    list_assessments_for_workspace,
)

router = APIRouter(prefix="/arena/executive-report", tags=["Executive Security Report"])


def _workspace_id(user: dict) -> str:
    value = str(user.get("workspace_id") or "").strip()
    if not value:
        raise HTTPException(status_code=403, detail="Your account has no active workspace.")
    return value


def _readiness_records(workspace_id: str, project_id: str | None = None) -> list[dict]:
    # Import lazily to avoid a main.py <-> router import cycle.
    import main as arena_main

    connection = arena_main._readiness_db()
    try:
        if project_id:
            rows = connection.execute(
                """
                SELECT assessment_id, status, filename, project_id, files_extracted,
                       created_at, updated_at, report_json
                FROM production_readiness_jobs
                WHERE workspace_id=? AND project_id=? AND UPPER(status)='COMPLETED'
                ORDER BY created_at DESC
                """,
                (workspace_id, project_id),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT assessment_id, status, filename, project_id, files_extracted,
                       created_at, updated_at, report_json
                FROM production_readiness_jobs
                WHERE workspace_id=? AND UPPER(status)='COMPLETED'
                ORDER BY created_at DESC LIMIT 100
                """,
                (workspace_id,),
            ).fetchall()
    finally:
        connection.close()

    import json

    records = []
    for row in rows:
        try:
            report = json.loads(row["report_json"]) if row["report_json"] else None
        except (TypeError, ValueError):
            report = None
        records.append({
            "assessment_id": row["assessment_id"],
            "status": row["status"],
            "filename": row["filename"],
            "project_id": row["project_id"],
            "files_extracted": row["files_extracted"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "report": report,
        })
    return records




def _github_metadata(assessment_id: str) -> dict | None:
    """Return the pinned GitHub identity for an already workspace-authorized assessment."""
    try:
        from github_integration.storage import get_assessment_source
        row = get_assessment_source(assessment_id)
    except Exception:
        return None
    if not row:
        return None
    owner = str(row.get("owner") or "").strip()
    repo = str(row.get("repo") or "").strip()
    branch = str(row.get("branch") or "").strip()
    commit_sha = str(row.get("commit_sha") or "").strip()
    if not (owner and repo and branch and commit_sha):
        return None
    return {
        "type": "github",
        "repository": f"{owner}/{repo}",
        "repository_url": row.get("repo_url"),
        "branch": branch,
        "commit_sha": commit_sha,
        "pinned_revision": True,
    }


def _same_project_identity(
    selected_project_id: str,
    selected_github: dict | None,
    candidate_project_id: str,
    candidate_github: dict | None,
) -> bool:
    if selected_github and candidate_github:
        return (
            str(selected_github.get("repository") or "").casefold()
            == str(candidate_github.get("repository") or "").casefold()
            and str(selected_github.get("branch") or "").casefold()
            == str(candidate_github.get("branch") or "").casefold()
            and str(selected_github.get("commit_sha") or "").casefold()
            == str(candidate_github.get("commit_sha") or "").casefold()
        )
    # ZIP uploads are linked only by their exact persisted project identity.
    return bool(selected_project_id and candidate_project_id and selected_project_id == candidate_project_id)


def _project_identity_key(project_id: str, github: dict | None) -> str:
    if github:
        return "github:" + "|".join([
            str(github.get("repository") or "").casefold(),
            str(github.get("branch") or "").casefold(),
            str(github.get("commit_sha") or "").casefold(),
        ])
    return f"project:{project_id}" if project_id else ""

def _dependency_records(workspace_id: str, identity_key: str) -> list[dict]:
    """Return only reports explicitly linked to this exact project identity."""
    if not identity_key:
        return []
    try:
        import dependency_intelligence_routes as dependency_routes
        con = dependency_routes._connect()
        try:
            rows = con.execute(
                "SELECT analysis_id, filename, created_at, report_json FROM dependency_analyses WHERE workspace_id=? ORDER BY created_at DESC LIMIT 500",
                (workspace_id,),
            ).fetchall()
        finally:
            con.close()
    except Exception as exc:
        print(f"Executive report dependency lookup unavailable: {type(exc).__name__}")
        return []

    import json
    records = []
    for row in rows:
        try:
            report = json.loads(row["report_json"]) if row["report_json"] else {}
        except (TypeError, ValueError):
            continue
        link = report.get("arena_project_link") or {}
        if link.get("identity_key") != identity_key:
            continue
        records.append({
            "analysis_id": row["analysis_id"],
            "filename": row["filename"],
            "created_at": row["created_at"],
            "link": link,
            "report": report,
        })
    return records



def _release_records(workspace_id: str, identity_key: str) -> list[dict]:
    """Return only release reports explicitly linked to this exact project identity."""
    if not identity_key:
        return []
    try:
        import release_intelligence as release_routes
        con = release_routes._db()
        try:
            links = con.execute(
                """SELECT record_type, record_id, user_id, assessment_id, linked_at
                   FROM release_project_links
                   WHERE workspace_id=? AND identity_key=?
                   ORDER BY linked_at DESC LIMIT 200""",
                (workspace_id, identity_key),
            ).fetchall()
            records = []
            import json
            for link in links:
                if link["record_type"] == "release":
                    row = con.execute(
                        "SELECT envelope_json, created_at FROM release_evaluations WHERE release_id=? AND user_id=?",
                        (link["record_id"], link["user_id"]),
                    ).fetchone()
                    raw = row["envelope_json"] if row else None
                    created_at = row["created_at"] if row else link["linked_at"]
                else:
                    row = con.execute(
                        "SELECT comparison_json, created_at FROM release_comparisons WHERE comparison_id=? AND user_id=?",
                        (link["record_id"], link["user_id"]),
                    ).fetchone()
                    raw = row["comparison_json"] if row else None
                    created_at = row["created_at"] if row else link["linked_at"]
                if not raw:
                    continue
                try:
                    report = json.loads(raw)
                except (TypeError, ValueError):
                    continue
                records.append({
                    "record_type": link["record_type"],
                    "record_id": link["record_id"],
                    "assessment_id": link["assessment_id"],
                    "linked_at": link["linked_at"],
                    "created_at": created_at,
                    "report": report,
                })
            return records
        finally:
            con.close()
    except Exception as exc:
        print(f"Executive report release lookup unavailable: {type(exc).__name__}")
        return []




def _engineering_records(workspace_id: str, assessment_ids: list[str]) -> list[dict]:
    """Return engineering runs tied to the exact completed assessment IDs in this report."""
    ids = list(dict.fromkeys(str(value) for value in assessment_ids if value))
    if not ids:
        return []
    try:
        import engineering_intelligence as engineering_routes
        con = engineering_routes._db()
        try:
            placeholders = ",".join("?" for _ in ids)
            rows = con.execute(
                f"""SELECT run_id, assessment_id, run_type, title, report_json, created_at
                    FROM engineering_runs
                    WHERE workspace_id=? AND assessment_id IN ({placeholders})
                    ORDER BY created_at DESC LIMIT 200""",
                [workspace_id, *ids],
            ).fetchall()
        finally:
            con.close()
    except Exception as exc:
        print(f"Executive report engineering lookup unavailable: {type(exc).__name__}")
        return []

    import json
    records = []
    for row in rows:
        try:
            report = json.loads(row["report_json"]) if row["report_json"] else {}
        except (TypeError, ValueError):
            continue
        records.append({
            "run_id": row["run_id"],
            "assessment_id": row["assessment_id"],
            "run_type": row["run_type"],
            "title": row["title"],
            "created_at": row["created_at"],
            "report": report,
        })
    return records



def _severity(value: Any) -> str:
    text = str(value or "").strip().upper()
    aliases = {"CRITICAL": "CRITICAL", "SEVERE": "CRITICAL", "HIGH": "HIGH",
               "MEDIUM": "MEDIUM", "MODERATE": "MEDIUM", "LOW": "LOW",
               "INFO": "INFO", "INFORMATIONAL": "INFO"}
    return aliases.get(text, "")


def _collect_findings(value: Any, output: list[dict], seen: set[str], depth: int = 0) -> None:
    if depth > 12 or len(output) >= 500:
        return
    if isinstance(value, dict):
        title = value.get("title") or value.get("name") or value.get("message")
        severity = _severity(value.get("severity") or value.get("priority") or value.get("risk"))
        if title and severity:
            fingerprint = "|".join([
                str(title).strip().lower(),
                severity,
                str(value.get("file") or value.get("path") or ""),
                str(value.get("line") or ""),
            ])
            if fingerprint not in seen:
                seen.add(fingerprint)
                output.append({
                    "title": str(title),
                    "severity": severity,
                    "category": value.get("category") or value.get("type") or "General",
                    "file": value.get("file") or value.get("path"),
                    "line": value.get("line"),
                    "impact": value.get("impact") or value.get("description") or value.get("why_it_matters"),
                    "recommendation": value.get("recommendation") or value.get("recommended_action") or value.get("remediation"),
                    "status": value.get("verification_status") or value.get("status") or "Requires validation",
                    "evidence": value.get("evidence") or value.get("source_reference"),
                })
        for child in value.values():
            if isinstance(child, (dict, list)):
                _collect_findings(child, output, seen, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _collect_findings(child, output, seen, depth + 1)


def _build_summary(sources: dict) -> dict:
    findings: list[dict] = []
    seen: set[str] = set()
    security_records = sources.get("security_command") or []
    readiness_records = sources.get("production_readiness") or []
    dependency_records = sources.get("dependency_intelligence") or []
    release_records = sources.get("release_intelligence") or []
    if isinstance(security_records, dict):
        security_records = [security_records]
    if isinstance(readiness_records, dict):
        readiness_records = [readiness_records]
    if isinstance(dependency_records, dict):
        dependency_records = [dependency_records]
    if isinstance(release_records, dict):
        release_records = [release_records]
    for security in security_records:
        _collect_findings(security.get("arena"), findings, seen)
    for readiness in readiness_records:
        _collect_findings(readiness.get("report"), findings, seen)
    for dependency in dependency_records:
        _collect_findings(dependency.get("report"), findings, seen)
    for release in release_records:
        _collect_findings(release.get("report"), findings, seen)

    release_decisions = []
    for release in release_records:
        report = release.get("report") or {}
        decision = report.get("decision") or {}
        status = str(decision.get("status") or report.get("status") or "").upper()
        if status:
            release_decisions.append({
                "record_type": release.get("record_type"),
                "record_id": release.get("record_id"),
                "status": status,
                "created_at": release.get("created_at"),
                "reasons": decision.get("reasons") or [],
            })

    engineering_activity = {
        "changeverse": [],
        "runtime_shadow": [],
        "incident_replay": [],
    }
    engineering_type_map = {
        "CHANGEVERSE": "changeverse",
        "RUNTIME_SHADOW": "runtime_shadow",
        "INCIDENT_REPLAY": "incident_replay",
    }
    for run in sources.get("engineering_intelligence") or []:
        key = engineering_type_map.get(str(run.get("run_type") or "").upper())
        if not key:
            continue
        run_report = run.get("report") or {}
        engineering_activity[key].append({
            "run_id": run.get("run_id"),
            "title": run.get("title"),
            "created_at": run.get("created_at"),
            "summary": run_report.get("summary") or {},
            "confidence": run_report.get("confidence"),
            "patterns": run_report.get("patterns") or [],
        })

    counts = Counter(item["severity"] for item in findings)
    release_statuses = {item["status"] for item in release_decisions}
    if "BLOCK" in release_statuses:
        posture = "Release blocked by policy"
        posture_detail = "At least one explicitly linked Release Intelligence decision blocked the supplied release evidence."
    elif counts["CRITICAL"] or counts["HIGH"]:
        posture = "Priority review required"
        posture_detail = "One or more linked assessments reported critical or high-severity findings."
    elif "REVIEW" in release_statuses:
        posture = "Release review required"
        posture_detail = "At least one linked release comparison requires review under its saved evidence and policy."
    elif findings:
        posture = "Review recommended"
        posture_detail = "Linked assessments reported findings that should be reviewed and validated."
    else:
        posture = "Insufficient severity-rated evidence"
        posture_detail = "No severity-rated findings were extracted from the linked reports. This is not a security clearance."
    recommendations = []
    seen_recommendations = set()
    for finding in findings:
        recommendation = finding.get("recommendation")
        if recommendation:
            key = str(recommendation).strip().lower()
            if key and key not in seen_recommendations:
                seen_recommendations.add(key)
                recommendations.append(str(recommendation))
    return {
        "posture": posture,
        "posture_detail": posture_detail,
        "finding_count": len(findings),
        "severity_counts": {key: counts.get(key, 0) for key in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
        "findings": findings,
        "recommendations": recommendations[:30],
        "release_decisions": release_decisions[:100],
        "engineering_activity": {
            key: values[:50] for key, values in engineering_activity.items()
        },
    }


@router.get("/available")
def list_available_reports(user: dict = Depends(current_user)):
    """List completed source assessments available to the current workspace."""
    workspace_id = _workspace_id(user)
    items: dict[str, dict] = {}

    def add_item(record: dict, project_id: str, filename: str, center: str, github: dict | None):
        identity = (
            "github:" + "|".join([
                str(github.get("repository") or "").casefold(),
                str(github.get("branch") or "").casefold(),
                str(github.get("commit_sha") or "").casefold(),
            ])
            if github else f"project:{project_id}"
        )
        item = items.setdefault(identity, {
            "project_id": project_id,
            "filename": filename or "Project",
            "latest_at": record.get("completed_at") or record.get("updated_at") or record.get("created_at"),
            "assessment_ids": [],
            "sources": [],
            "source_metadata": github,
        })
        item["assessment_ids"].append(record["assessment_id"])
        if center not in item["sources"]:
            item["sources"].append(center)
        timestamp = record.get("completed_at") or record.get("updated_at") or record.get("created_at") or ""
        if str(timestamp) > str(item.get("latest_at") or ""):
            item["latest_at"] = timestamp

    for record in list_assessments_for_workspace(workspace_id, limit=100):
        if str(record.get("status") or "").upper() != "COMPLETED":
            continue
        detail = get_assessment_for_workspace(record["assessment_id"], workspace_id)
        if not detail:
            continue
        project = detail.get("project") or {}
        project_id = str(project.get("project_id") or "").strip()
        github = _github_metadata(record["assessment_id"])
        if not project_id and not github:
            continue
        add_item(record, project_id, project.get("filename") or record.get("filename"), "security_command", github)

    for record in _readiness_records(workspace_id):
        project_id = str(record.get("project_id") or "").strip()
        github = _github_metadata(record["assessment_id"])
        if not project_id and not github:
            continue
        add_item(record, project_id, record.get("filename"), "production_readiness", github)

    return {
        "reports": sorted(items.values(), key=lambda item: str(item.get("latest_at") or ""), reverse=True),
        "count": len(items),
    }


@router.get("/{assessment_id}")
def get_executive_report(assessment_id: str, user: dict = Depends(current_user)):
    """Build an on-demand report from completed, same-project assessment records."""
    workspace_id = _workspace_id(user)
    security_detail = get_assessment_for_workspace(assessment_id, workspace_id)
    readiness_selected = None
    if not security_detail:
        readiness_selected = next(
            (item for item in _readiness_records(workspace_id) if item["assessment_id"] == assessment_id),
            None,
        )
        if not readiness_selected:
            raise HTTPException(status_code=404, detail="Completed assessment not found in this workspace.")
        project_id = str(readiness_selected.get("project_id") or "").strip()
        if not project_id:
            raise HTTPException(status_code=409, detail="This assessment has no reliable project identity.")
    else:
        status = str((security_detail.get("assessment") or {}).get("status") or "").upper()
        if status != "COMPLETED":
            raise HTTPException(status_code=409, detail="Executive reports are available only after an assessment is completed.")
        project_id = str((security_detail.get("project") or {}).get("project_id") or "").strip()
        if not project_id:
            raise HTTPException(status_code=409, detail="This assessment has no reliable project identity.")

    selected_github = _github_metadata(assessment_id)
    security_records = []
    for record in list_assessments_for_workspace(workspace_id, limit=100):
        if str(record.get("status") or "").upper() != "COMPLETED":
            continue
        detail = get_assessment_for_workspace(record["assessment_id"], workspace_id)
        if not detail:
            continue
        candidate_project_id = str((detail.get("project") or {}).get("project_id") or "")
        candidate_github = _github_metadata(record["assessment_id"])
        if _same_project_identity(project_id, selected_github, candidate_project_id, candidate_github):
            detail["source_metadata"] = candidate_github
            security_records.append(detail)

    readiness_records = []
    for record in _readiness_records(workspace_id):
        candidate_project_id = str(record.get("project_id") or "")
        candidate_github = _github_metadata(record["assessment_id"])
        if _same_project_identity(project_id, selected_github, candidate_project_id, candidate_github):
            record["source_metadata"] = candidate_github
            readiness_records.append(record)

    if security_detail and not any(
        (item.get("assessment") or {}).get("assessment_id") == assessment_id
        for item in security_records
    ):
        security_detail["source_metadata"] = selected_github
        security_records.append(security_detail)
    if readiness_selected and not any(item["assessment_id"] == assessment_id for item in readiness_records):
        readiness_selected["source_metadata"] = selected_github
        readiness_records.append(readiness_selected)

    # Dependency reports are included only after an explicit user link to a
    # completed assessment, and only when its stable project identity matches.
    identity_key = _project_identity_key(project_id, selected_github)
    dependency_records = _dependency_records(workspace_id, identity_key)
    release_records = _release_records(workspace_id, identity_key)
    matching_assessment_ids = [
        (item.get("assessment") or {}).get("assessment_id")
        for item in security_records
        if (item.get("assessment") or {}).get("assessment_id")
    ]
    engineering_records = _engineering_records(workspace_id, matching_assessment_ids)

    sources = {
        "security_command": security_records,
        "production_readiness": readiness_records,
        "dependency_intelligence": dependency_records,
        "release_intelligence": release_records,
        "engineering_intelligence": engineering_records,
    }
    if not security_records and not readiness_records:
        raise HTTPException(status_code=404, detail="No completed reports are available for this project.")

    selected = security_detail or {"project": {
        "project_id": project_id,
        "filename": readiness_selected.get("filename"),
        "files_extracted": readiness_selected.get("files_extracted"),
    }}
    project = selected.get("project") or {}
    if not project.get("filename") and readiness_records:
        project["filename"] = readiness_records[0].get("filename")

    return {
        "report_id": assessment_id,
        "generated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "project": project,
        "source_metadata": selected_github,
        "source_assessment_ids": {
            "security_command": [
                item["assessment"]["assessment_id"] for item in security_records
                if item.get("assessment")
            ],
            "production_readiness": [item["assessment_id"] for item in readiness_records],
            "dependency_intelligence": [item["analysis_id"] for item in dependency_records],
            "release_intelligence": [item["record_id"] for item in release_records],
            "engineering_intelligence": [item["run_id"] for item in engineering_records],
        },
        "sources": sources,
        "source_availability": {
            "security_command": "COMPLETED" if security_records else "NOT_ASSESSED",
            "production_readiness": "COMPLETED" if readiness_records else "NOT_ASSESSED",
            "dependency_intelligence": "COMPLETED" if dependency_records else "NOT_LINKED_TO_PROJECT",
            "release_intelligence": "COMPLETED" if release_records else "NOT_LINKED_TO_PROJECT",
            "changeverse": "COMPLETED" if any(item.get("run_type") == "CHANGEVERSE" for item in engineering_records) else "NOT_RUN",
            "runtime_shadow": "COMPLETED" if any(item.get("run_type") == "RUNTIME_SHADOW" for item in engineering_records) else "NOT_RUN",
            "incident_replay": "COMPLETED" if any(item.get("run_type") == "INCIDENT_REPLAY" for item in engineering_records) else "NOT_RUN",
        },
        "summary": _build_summary(sources),
        "limitations": [
            "Only completed Security Command and Production Readiness reports with the exact same persisted project_id are combined.",
            "Dependency Intelligence reports are included only when a workspace member explicitly links them to a completed assessment with the same exact project identity.",
            "Release Intelligence reports are included only after an authenticated user explicitly links the saved decision or comparison to a completed assessment; commit mismatches are rejected when both sides provide a pinned SHA.",
            "CHANGEVERSE, RUNTIME SHADOW and INCIDENT REPLAY runs are included only when they were generated from one of the exact Security Command assessment IDs already linked to this project. Their heuristic and snapshot limitations remain in force.",
            "A missing assessment is shown as Not assessed; it is not interpreted as a passing result.",
            "This report summarizes saved assessment evidence and does not certify that the project is secure or production-ready.",
        ],
    }
