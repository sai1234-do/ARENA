"""MongoDB persistence for Dependency Intelligence reports and OpenVEX evidence."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from mongodb_store import get_database
from workspace_usage import register_bytes, remove_asset


def _collections():
    db = get_database()
    reports = db["dependency_analyses"]
    evidence = db["openvex_evidence_links"]

    reports.create_index("analysis_id", unique=True)
    reports.create_index([("workspace_id", 1), ("created_at", -1)])

    evidence.create_index("evidence_id", unique=True)
    evidence.create_index(
        [("workspace_id", 1), ("document_id", 1), ("created_at", -1)]
    )
    evidence.create_index(
        [("workspace_id", 1), ("document_id", 1), ("statement_fingerprint", 1)]
    )

    return reports, evidence


def _report_document(
    report: dict,
    filename: str,
    workspace_id: str,
) -> dict:
    report_json = json.dumps(report, ensure_ascii=False, default=str)
    return {
        "analysis_id": str(report["analysis_id"]),
        "workspace_id": str(workspace_id),
        "filename": str(filename),
        "created_at": str(report["created_at"]),
        "report_json": report_json,
    }


def save_report(report: dict, filename: str, workspace_id: str) -> dict:
    """Persist a report and account for its storage usage."""
    reports, _ = _collections()
    document = _report_document(report, filename, workspace_id)
    analysis_id = document["analysis_id"]
    size = len(document["report_json"].encode("utf-8"))

    usage = register_bytes(
        workspace_id,
        analysis_id,
        "dependency_analysis_reports",
        size,
    )
    if not usage.get("accepted"):
        raise ValueError("STORAGE_LIMIT_EXCEEDED")

    try:
        reports.insert_one(document)
    except Exception:
        try:
            remove_asset(workspace_id, analysis_id)
        except Exception as cleanup_exc:
            print(
                "Dependency Intelligence quota rollback failed: "
                f"{type(cleanup_exc).__name__}"
            )
        raise

    return report


def get_report(workspace_id: str, analysis_id: str) -> dict | None:
    reports, _ = _collections()
    document = reports.find_one(
        {
            "workspace_id": str(workspace_id),
            "analysis_id": str(analysis_id),
        },
        {"_id": 0, "report_json": 1},
    )
    if not document:
        return None
    try:
        return json.loads(document["report_json"])
    except (KeyError, TypeError, json.JSONDecodeError):
        return None


def list_reports(workspace_id: str, limit: int = 25) -> list[dict]:
    reports, _ = _collections()
    cursor = (
        reports.find(
            {"workspace_id": str(workspace_id)},
            {"_id": 0, "analysis_id": 1, "filename": 1,
             "created_at": 1, "report_json": 1},
        )
        .sort("created_at", -1)
        .limit(max(1, min(int(limit), 100)))
    )

    result = []
    for document in cursor:
        try:
            report = json.loads(document.get("report_json") or "{}")
        except (TypeError, json.JSONDecodeError):
            report = {}

        result.append({
            "analysis_id": document.get("analysis_id"),
            "filename": document.get("filename") or report.get("filename"),
            "created_at": document.get("created_at") or report.get("created_at"),
            "summary": report.get("summary", {}),
            "decision": report.get("decision", "UNASSESSED"),
            "osv_status": report.get("osv_status", ""),
            "arena_project_link": report.get("arena_project_link"),
        })

    return result


def update_report(
    workspace_id: str,
    analysis_id: str,
    report: dict,
) -> bool:
    reports, _ = _collections()
    result = reports.update_one(
        {
            "workspace_id": str(workspace_id),
            "analysis_id": str(analysis_id),
        },
        {
            "$set": {
                "report_json": json.dumps(
                    report,
                    ensure_ascii=False,
                    default=str,
                )
            }
        },
    )
    return result.matched_count > 0


def delete_report(workspace_id: str, analysis_id: str) -> bool:
    reports, _ = _collections()
    result = reports.delete_one(
        {
            "workspace_id": str(workspace_id),
            "analysis_id": str(analysis_id),
        }
    )
    return result.deleted_count > 0


def list_report_sources(workspace_id: str, limit: int = 50) -> list[dict]:
    reports, _ = _collections()
    cursor = (
        reports.find(
            {"workspace_id": str(workspace_id)},
            {"_id": 0, "analysis_id": 1, "filename": 1,
             "created_at": 1, "report_json": 1},
        )
        .sort("created_at", -1)
        .limit(max(1, min(int(limit), 100)))
    )

    result = []
    for document in cursor:
        try:
            report = json.loads(document.get("report_json") or "{}")
        except (TypeError, json.JSONDecodeError):
            report = {}

        result.append({
            "source_id": document.get("analysis_id"),
            "filename": document.get("filename") or report.get("filename"),
            "created_at": document.get("created_at") or report.get("created_at"),
            "advisory_count": len(report.get("advisories") or []),
            "decision": report.get("decision", "UNASSESSED"),
        })

    return result


def insert_evidence_link(document: dict) -> dict:
    _, evidence = _collections()
    payload = dict(document)
    payload["evidence_id"] = str(payload["evidence_id"])
    payload["workspace_id"] = str(payload["workspace_id"])
    payload["document_id"] = str(payload["document_id"])
    evidence.insert_one(payload)
    return payload


def list_evidence_links(
    workspace_id: str,
    document_id: str,
) -> list[dict]:
    _, evidence = _collections()
    return list(
        evidence.find(
            {
                "workspace_id": str(workspace_id),
                "document_id": str(document_id),
            },
            {"_id": 0},
        ).sort("created_at", -1)
    )


def migrate_legacy_rows(
    report_rows: list[dict],
    evidence_rows: list[dict],
) -> dict[str, int]:
    """Idempotently copy legacy SQLite rows into MongoDB."""
    reports, evidence = _collections()
    report_count = 0
    evidence_count = 0

    for row in report_rows:
        key = str(row.get("analysis_id") or "").strip()
        if not key:
            continue
        document = {
            "analysis_id": key,
            "workspace_id": str(row.get("workspace_id") or ""),
            "filename": str(row.get("filename") or "project.zip"),
            "created_at": str(row.get("created_at") or ""),
            "report_json": str(row.get("report_json") or "{}"),
        }
        reports.replace_one(
            {"analysis_id": key},
            document,
            upsert=True,
        )
        report_count += 1

    for row in evidence_rows:
        key = str(row.get("evidence_id") or "").strip()
        if not key:
            continue
        document = {
            "evidence_id": key,
            "workspace_id": str(row.get("workspace_id") or ""),
            "document_id": str(row.get("document_id") or ""),
            "statement_fingerprint": str(row.get("statement_fingerprint") or ""),
            "statement_index": int(row.get("statement_index") or 0),
            "source_type": str(row.get("source_type") or ""),
            "source_id": str(row.get("source_id") or ""),
            "evidence_json": str(row.get("evidence_json") or "{}"),
            "created_by": str(row.get("created_by") or ""),
            "created_at": str(row.get("created_at") or ""),
        }
        evidence.replace_one(
            {"evidence_id": key},
            document,
            upsert=True,
        )
        evidence_count += 1

    return {
        "dependency_analyses": report_count,
        "openvex_evidence_links": evidence_count,
    }