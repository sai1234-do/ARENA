"""Private, workspace-scoped evidence links for OpenVEX statements."""
from __future__ import annotations
import hashlib, json, sqlite3, uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from auth_routes import current_user
from assessment_store import list_assessments_for_workspace, get_assessment_for_workspace
from dependency_intelligence_routes import _get_dependency_report
from openvex_intelligence import _connection, _get_row, _workspace, _now

router = APIRouter(prefix="/arena/openvex", tags=["OpenVEX evidence"])

class EvidenceLinkRequest(BaseModel):
    source_type: Literal["dependency_analysis", "security_assessment"]
    source_id: str = Field(min_length=1, max_length=100)
    advisory_index: int | None = Field(default=None, ge=0, le=499)
    note: str | None = Field(default=None, max_length=1000)

def _fingerprint(statement: dict) -> str:
    canonical = json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

def _ensure_table(con):
    con.execute("""CREATE TABLE IF NOT EXISTS openvex_evidence_links (
        evidence_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, document_id TEXT NOT NULL,
        statement_fingerprint TEXT NOT NULL, statement_index INTEGER NOT NULL,
        source_type TEXT NOT NULL, source_id TEXT NOT NULL, evidence_json TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at TEXT NOT NULL
    )""")
    con.execute("""CREATE INDEX IF NOT EXISTS idx_openvex_evidence_document
        ON openvex_evidence_links(workspace_id, document_id, statement_fingerprint)""")

@router.get("/evidence/sources")
def evidence_sources(user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    con = sqlite3.connect(Path(__file__).resolve().parent / "workspace" / "dependency_intelligence.sqlite3", timeout=10)
    con.row_factory = sqlite3.Row
    try:
        con.execute("""CREATE TABLE IF NOT EXISTS dependency_analyses (
            analysis_id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, filename TEXT NOT NULL,
            report_json TEXT NOT NULL, created_at TEXT NOT NULL)""")
        rows = con.execute("""SELECT analysis_id, filename, created_at, report_json
            FROM dependency_analyses WHERE workspace_id=? ORDER BY created_at DESC LIMIT 50""", (workspace_id,)).fetchall()
        dependency = []
        for row in rows:
            report = json.loads(row["report_json"])
            dependency.append({"source_id": row["analysis_id"], "filename": row["filename"],
                "created_at": row["created_at"], "advisory_count": len(report.get("advisories") or []),
                "decision": report.get("decision", "UNASSESSED")})
    finally:
        con.close()
    return {"dependency_analyses": dependency,
            "security_assessments": list_assessments_for_workspace(workspace_id, limit=50)}

@router.post("/documents/{document_id}/statements/{statement_index}/evidence", status_code=201)
def attach_statement_evidence(document_id: str, statement_index: int, body: EvidenceLinkRequest,
                              user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    if user.get("workspace_role", "owner") == "reviewer":
        raise HTTPException(status_code=403, detail="Reviewer accounts cannot modify private evidence links.")
    with _connection() as con:
        _ensure_table(con)
        row = _get_row(con, workspace_id, document_id)
        if row["state"] not in {"DRAFT", "REJECTED"}:
            raise HTTPException(status_code=409, detail="Evidence can only be attached while the OpenVEX document is a draft or rejected.")
        document = json.loads(row["document_json"])
        statements = document.get("statements") or []
        if statement_index < 0 or statement_index >= len(statements):
            raise HTTPException(status_code=404, detail="OpenVEX statement was not found.")
        statement = statements[statement_index]
        if body.source_type == "dependency_analysis":
            report = _get_dependency_report(workspace_id, body.source_id)
            if not report:
                raise HTTPException(status_code=404, detail="Dependency analysis was not found in this workspace.")
            advisories = report.get("advisories") or []
            if not advisories:
                raise HTTPException(status_code=422, detail="This dependency analysis contains no OSV advisories to link.")
            if body.advisory_index is None or body.advisory_index >= len(advisories):
                raise HTTPException(status_code=422, detail=f"Choose an advisory index from 0 to {len(advisories)-1}.")
            advisory = advisories[body.advisory_index]
            evidence = {
                "source": "ARENA Dependency Intelligence",
                "analysis_id": body.source_id,
                "filename": report.get("filename"),
                "analysis_version": report.get("analysis_version"),
                "advisory": {key: advisory.get(key) for key in (
                    "id", "package", "version", "ecosystem", "summary", "reachability",
                    "reachability_reason", "evidence", "import_evidence", "references",
                    "dependency_match_status", "priority"
                ) if key in advisory},
                "limitations": report.get("limitations", []),
            }
        else:
            assessment = get_assessment_for_workspace(body.source_id, workspace_id)
            if not assessment:
                raise HTTPException(status_code=404, detail="Security assessment was not found in this workspace.")
            arena = assessment.get("arena") or {}
            stages = arena.get("stages") if isinstance(arena, dict) else {}
            stages = stages if isinstance(stages, dict) else {}
            understanding = stages.get("understanding") if isinstance(stages.get("understanding"), dict) else {}
            failure = stages.get("failure_analysis") if isinstance(stages.get("failure_analysis"), dict) else {}
            evidence = {
                "source": "ARENA Security Command Center",
                "assessment_id": body.source_id,
                "filename": assessment.get("project", {}).get("filename"),
                "assessment_status": assessment.get("assessment", {}).get("status"),
                "result_status": assessment.get("assessment", {}).get("result_status"),
                "pipeline_status": arena.get("status"),
                "stage_statuses": {name: (value.get("status") if isinstance(value, dict) else None)
                                   for name, value in stages.items()},
                "source_evidence": (understanding.get("source_evidence") or [])[:10],
                "failure_analysis": {key: failure.get(key) for key in ("status", "analysis_type", "root_cause", "affected_component")
                                    if key in failure},
                "scope": arena.get("assessment_scope"),
                "source_vulnerability_confirmed": bool(arena.get("source_vulnerability_confirmed", False)),
            }
        evidence["note"] = body.note
        evidence_id = str(uuid.uuid4())
        con.execute("""INSERT INTO openvex_evidence_links
            (evidence_id, workspace_id, document_id, statement_fingerprint, statement_index,
             source_type, source_id, evidence_json, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (evidence_id, workspace_id, document_id, _fingerprint(statement), statement_index,
             body.source_type, body.source_id, json.dumps(evidence, ensure_ascii=False, default=str),
             str(user.get("user_id") or ""), _now()))
    return {"evidence_id": evidence_id, "statement_index": statement_index, "evidence": evidence,
            "message": "Evidence linked privately. OpenVEX status was not changed."}

@router.get("/documents/{document_id}/evidence")
def list_document_evidence(document_id: str, user: dict = Depends(current_user)):
    workspace_id = _workspace(user)
    with _connection() as con:
        _ensure_table(con)
        row = _get_row(con, workspace_id, document_id)
        document = json.loads(row["document_json"])
        fingerprints = {_fingerprint(s): i for i, s in enumerate(document.get("statements") or [])}
        rows = con.execute("""SELECT * FROM openvex_evidence_links
            WHERE workspace_id=? AND document_id=? ORDER BY created_at DESC""",
            (workspace_id, document_id)).fetchall()
    links = []
    for item in rows:
        fingerprint = item["statement_fingerprint"]
        links.append({
            "evidence_id": item["evidence_id"],
            "statement_index": fingerprints.get(fingerprint, item["statement_index"]),
            "orphaned": fingerprint not in fingerprints,
            "source_type": item["source_type"], "source_id": item["source_id"],
            "evidence": json.loads(item["evidence_json"]), "created_at": item["created_at"],
        })
    return {"evidence": links}
