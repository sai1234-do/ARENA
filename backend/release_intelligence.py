from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, ConfigDict

from auth_routes import current_user

router = APIRouter(prefix="/arena/release-intelligence", tags=["Release Intelligence"])
DB_PATH = Path(__file__).resolve().parent / "workspace" / "release_intelligence.sqlite3"
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
SCHEMA = "https://arena.security/schemas/release-envelope/v1"
DIGEST_RE = re.compile(r"^[a-f0-9]{64}$")
SEVERITY_WEIGHT = {"CRITICAL": 10.0, "HIGH": 6.0, "MEDIUM": 3.0, "LOW": 1.0, "INFO": 0.25, "UNKNOWN": 2.0}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db():
    con = sqlite3.connect(DB_PATH, timeout=20)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("""CREATE TABLE IF NOT EXISTS release_policies (
        policy_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL,
        block_critical INTEGER NOT NULL, block_high INTEGER NOT NULL,
        max_unknown INTEGER NOT NULL, require_checker INTEGER NOT NULL,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(user_id,name))""")
    con.execute("""CREATE TABLE IF NOT EXISTS release_evaluations (
        release_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, policy_id TEXT NOT NULL,
        status TEXT NOT NULL, envelope_json TEXT NOT NULL, created_at TEXT NOT NULL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS release_snapshots (
        snapshot_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, project TEXT NOT NULL,
        version TEXT NOT NULL, commit_sha TEXT, branch TEXT, snapshot_json TEXT NOT NULL,
        created_at TEXT NOT NULL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS release_comparisons (
        comparison_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, project TEXT NOT NULL,
        baseline_version TEXT NOT NULL, candidate_version TEXT NOT NULL,
        comparison_json TEXT NOT NULL, created_at TEXT NOT NULL)""")
    # Explicit, workspace-scoped association to a completed ARENA assessment.
    # Existing release records remain untouched until a user links them.
    con.execute("""CREATE TABLE IF NOT EXISTS release_project_links (
        record_type TEXT NOT NULL CHECK(record_type IN ('release','comparison')),
        record_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        assessment_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        identity_key TEXT NOT NULL,
        source_metadata_json TEXT,
        linked_at TEXT NOT NULL,
        PRIMARY KEY(record_type, record_id)
    )""")
    con.execute("CREATE INDEX IF NOT EXISTS idx_release_project_links_workspace ON release_project_links(workspace_id, identity_key)")
    con.commit()
    return con


class PolicyInput(BaseModel):
    name: str = Field(default="Default production policy", min_length=2, max_length=80)
    block_critical: bool = True
    block_high: bool = True
    max_unknown: int = Field(default=0, ge=0, le=100000)
    require_checker: bool = True


class ReleaseInput(BaseModel):
    policy_id: str | None = None
    project_name: str = Field(default="Untitled release", max_length=120)
    version: str = Field(default="unversioned", max_length=80)
    commit_sha: str = Field(default="", max_length=64)
    branch: str = Field(default="", max_length=200)
    critical_findings: int = Field(default=0, ge=0, le=100000)
    high_findings: int = Field(default=0, ge=0, le=100000)
    unknown_findings: int = Field(default=0, ge=0, le=100000)
    checker_status: str = Field(default="PASS", pattern="^(PASS|FAIL|NOT_RUN|BYPASSED)$")
    dependency_analysis_complete: bool = True
    evidence_reference: str = Field(default="", max_length=500)


class Finding(BaseModel):
    model_config = ConfigDict(extra="allow")
    finding_id: str | None = Field(default=None, max_length=240)
    advisory_id: str | None = Field(default=None, max_length=240)
    rule_id: str | None = Field(default=None, max_length=240)
    title: str = Field(default="Untitled finding", max_length=500)
    package: str | None = Field(default=None, max_length=240)
    version: str | None = Field(default=None, max_length=120)
    file: str | None = Field(default=None, max_length=500)
    line: int | None = Field(default=None, ge=1)
    severity: str = "UNKNOWN"
    reachability: str = "UNKNOWN"
    attack_path: str | None = Field(default=None, max_length=1000)
    evidence_refs: list[str] = Field(default_factory=list, max_length=30)
    remediation_status: str | None = None
    verification_status: str | None = None


class SnapshotInput(BaseModel):
    project: str = Field(min_length=1, max_length=120)
    version: str = Field(min_length=1, max_length=80)
    commit_sha: str | None = Field(default=None, max_length=64)
    branch: str | None = Field(default=None, max_length=200)
    findings: list[Finding] = Field(default_factory=list, max_length=20000)
    checker_status: str = Field(default="NOT_RUN", pattern="^(PASS|FAIL|NOT_RUN|BYPASSED)$")
    dependency_analysis_complete: bool = False
    evidence_reference: str | None = Field(default=None, max_length=500)
    captured_at: str | None = Field(default=None, max_length=80)


class CompareInput(BaseModel):
    baseline: SnapshotInput
    candidate: SnapshotInput
    policy_id: str | None = None


class ReleaseProjectLinkInput(BaseModel):
    record_type: Literal["release", "comparison"]
    record_id: str = Field(min_length=1, max_length=80)
    assessment_id: str = Field(min_length=1, max_length=80)


def _policy(row):
    return {"policy_id": row["policy_id"], "name": row["name"],
            "block_critical": bool(row["block_critical"]), "block_high": bool(row["block_high"]),
            "max_unknown": row["max_unknown"], "require_checker": bool(row["require_checker"]),
            "created_at": row["created_at"], "updated_at": row["updated_at"]}


def _canonical_envelope(envelope: dict[str, Any]) -> bytes:
    payload = dict(envelope)
    payload.pop("integrity", None)
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _digest(envelope: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_envelope(envelope)).hexdigest()


def _finding_dict(f: Finding | dict[str, Any]) -> dict[str, Any]:
    return f.model_dump(exclude_none=True) if isinstance(f, Finding) else dict(f)


def _fingerprint(f: dict[str, Any]) -> str:
    explicit = f.get("finding_id") or f.get("advisory_id") or f.get("rule_id")
    if explicit:
        raw = "|".join([str(explicit).strip().lower(), str(f.get("package") or "").lower(), str(f.get("file") or "").lower()])
    else:
        raw = "|".join([str(f.get("title") or "").strip().lower(), str(f.get("package") or "").lower(),
                        str(f.get("file") or "").lower(), str(f.get("rule_id") or "").lower()])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _severity(f: dict[str, Any]) -> str:
    value = str(f.get("severity") or "UNKNOWN").upper()
    return value if value in SEVERITY_WEIGHT else "UNKNOWN"


def _reachability(f: dict[str, Any]) -> str:
    value = str(f.get("reachability") or f.get("reachability_status") or "UNKNOWN").upper()
    aliases = {"REACHABLE": "REACHABLE", "CONFIRMED_REACHABLE": "REACHABLE", "DORMANT": "DORMANT",
               "UNREACHABLE": "DORMANT", "NOT_REACHABLE": "DORMANT", "REVIEW_REQUIRED": "REVIEW_REQUIRED",
               "POTENTIAL": "REVIEW_REQUIRED", "UNKNOWN": "UNKNOWN"}
    return aliases.get(value, "UNKNOWN")


def _risk_score(findings: list[dict[str, Any]]) -> tuple[int, float]:
    raw = 0.0
    for f in findings:
        weight = SEVERITY_WEIGHT[_severity(f)]
        reach = _reachability(f)
        multiplier = 1.6 if reach == "REACHABLE" else 1.2 if reach == "REVIEW_REQUIRED" else 1.0
        raw += weight * multiplier
    score = round(100 * (1 - math.exp(-raw / 34)), 1)
    return int(round(score)), raw


def _snapshot_dict(s: SnapshotInput) -> dict[str, Any]:
    return {"project": s.project.strip(), "version": s.version.strip(), "commit_sha": s.commit_sha,
            "branch": s.branch, "findings": [_finding_dict(f) for f in s.findings],
            "checker_status": s.checker_status, "dependency_analysis_complete": s.dependency_analysis_complete,
            "evidence_reference": s.evidence_reference, "captured_at": s.captured_at or _now()}


@router.get("/policies")
def list_policies(user: dict = Depends(current_user)):
    con = _db()
    try:
        rows = con.execute("SELECT * FROM release_policies WHERE user_id=? ORDER BY created_at", (user["user_id"],)).fetchall()
        if not rows:
            now, pid = _now(), str(uuid.uuid4())
            con.execute("INSERT INTO release_policies VALUES (?,?,?,?,?,?,?,?,?)", (pid,user["user_id"],"Default production policy",1,1,0,1,now,now))
            con.commit(); rows = con.execute("SELECT * FROM release_policies WHERE user_id=?", (user["user_id"],)).fetchall()
        return {"policies": [_policy(r) for r in rows]}
    finally: con.close()


@router.post("/policies")
def save_policy(body: PolicyInput, user: dict = Depends(current_user)):
    name = " ".join(body.name.split())
    if len(name) < 2:
        raise HTTPException(422, "Policy name must contain at least 2 non-space characters.")
    now, pid = _now(), str(uuid.uuid4())
    con = _db()
    try:
        # Case-insensitive uniqueness is enforced in application logic so legacy
        # databases with the original UNIQUE(user_id, name) constraint remain compatible.
        con.execute("BEGIN IMMEDIATE")
        duplicate = con.execute(
            "SELECT policy_id FROM release_policies WHERE user_id=? AND lower(name)=lower(?) LIMIT 1",
            (user["user_id"], name),
        ).fetchone()
        if duplicate:
            raise HTTPException(409, "A policy with this name already exists. Choose a different name.")
        con.execute(
            "INSERT INTO release_policies VALUES (?,?,?,?,?,?,?,?,?)",
            (pid, user["user_id"], name, int(body.block_critical), int(body.block_high),
             body.max_unknown, int(body.require_checker), now, now),
        )
        con.commit()
        return {"policy": _policy(con.execute("SELECT * FROM release_policies WHERE policy_id=? AND user_id=?", (pid, user["user_id"])).fetchone())}
    except HTTPException:
        con.rollback()
        raise
    except sqlite3.IntegrityError as exc:
        con.rollback()
        raise HTTPException(409, "A policy with this name already exists. Choose a different name.") from exc
    finally:
        con.close()


@router.put("/policies/{policy_id}")
def update_policy(policy_id: str, body: PolicyInput, user: dict = Depends(current_user)):
    name = " ".join(body.name.split())
    if len(name) < 2:
        raise HTTPException(422, "Policy name must contain at least 2 non-space characters.")
    now = _now()
    con = _db()
    try:
        con.execute("BEGIN IMMEDIATE")
        existing = con.execute(
            "SELECT policy_id FROM release_policies WHERE policy_id=? AND user_id=?",
            (policy_id, user["user_id"]),
        ).fetchone()
        if not existing:
            raise HTTPException(404, "Release policy not found in this workspace.")
        duplicate = con.execute(
            "SELECT policy_id FROM release_policies WHERE user_id=? AND lower(name)=lower(?) AND policy_id<>? LIMIT 1",
            (user["user_id"], name, policy_id),
        ).fetchone()
        if duplicate:
            raise HTTPException(409, "Another policy already uses this name. Choose a different name.")
        con.execute(
            "UPDATE release_policies SET name=?, block_critical=?, block_high=?, max_unknown=?, require_checker=?, updated_at=? WHERE policy_id=? AND user_id=?",
            (name, int(body.block_critical), int(body.block_high), body.max_unknown,
             int(body.require_checker), now, policy_id, user["user_id"]),
        )
        con.commit()
        row = con.execute("SELECT * FROM release_policies WHERE policy_id=? AND user_id=?", (policy_id, user["user_id"])).fetchone()
        return {"policy": _policy(row)}
    except HTTPException:
        con.rollback()
        raise
    except sqlite3.IntegrityError as exc:
        con.rollback()
        raise HTTPException(409, "A policy with this name already exists. Choose a different name.") from exc
    finally:
        con.close()


@router.post("/evaluate")
def evaluate_release(body: ReleaseInput, user: dict = Depends(current_user)):
    con = _db()
    try:
        row = con.execute("SELECT * FROM release_policies WHERE policy_id=? AND user_id=?",(body.policy_id,user["user_id"])).fetchone() if body.policy_id else con.execute("SELECT * FROM release_policies WHERE user_id=? ORDER BY created_at LIMIT 1",(user["user_id"],)).fetchone()
        if not row: raise HTTPException(404, "Release policy not found. Create or select a policy first.")
        policy = _policy(row); reasons=[]
        if policy["block_critical"] and body.critical_findings: reasons.append(f"{body.critical_findings} critical finding(s) exceed the allowed threshold of zero.")
        if policy["block_high"] and body.high_findings: reasons.append(f"{body.high_findings} high finding(s) exceed the allowed threshold of zero.")
        if body.unknown_findings > policy["max_unknown"]: reasons.append(f"{body.unknown_findings} unknown finding(s) exceed the policy limit of {policy['max_unknown']}.")
        if policy["require_checker"] and body.checker_status != "PASS": reasons.append(f"Checker status is {body.checker_status}; an explicit PASS is required.")
        if not body.dependency_analysis_complete: reasons.append("Dependency analysis is incomplete; release evidence is insufficient.")
        status="BLOCK" if reasons else "PASS"; created=_now(); rid=str(uuid.uuid4())
        envelope={"schema":SCHEMA,"release_id":rid,"created_at":created,"subject":{"project":body.project_name.strip(),"version":body.version.strip(),"commit_sha":body.commit_sha or None,"branch":body.branch.strip() or None},"decision":{"status":status,"reasons":reasons},"policy":policy,"evidence":{"critical_findings":body.critical_findings,"high_findings":body.high_findings,"unknown_findings":body.unknown_findings,"checker_status":body.checker_status,"dependency_analysis_complete":body.dependency_analysis_complete,"reference":body.evidence_reference or None},"issuer":"ARENA Release Intelligence","limitations":["This decision evaluates only the evidence supplied in this request.","A PASS is not a guarantee that software is vulnerability-free."]}
        envelope["integrity"]={"algorithm":"SHA-256","digest":_digest(envelope)}
        con.execute("INSERT INTO release_evaluations VALUES (?,?,?,?,?,?)",(rid,user["user_id"],policy["policy_id"],status,json.dumps(envelope,separators=(",",":")),created)); con.commit()
        return {"release":envelope}
    finally: con.close()


@router.post("/verify")
def verify_envelope(body: dict[str, Any], user: dict = Depends(current_user)):
    envelope = body.get("envelope") if isinstance(body, dict) else None
    if not isinstance(envelope, dict): raise HTTPException(422, "Expected an envelope object in the 'envelope' field.")
    integrity=envelope.get("integrity")
    if envelope.get("schema") != SCHEMA: return {"valid":False,"message":"Unsupported release envelope schema."}
    if not isinstance(integrity,dict) or integrity.get("algorithm") != "SHA-256": return {"valid":False,"message":"Missing or unsupported integrity metadata."}
    supplied=str(integrity.get("digest") or "")
    if not DIGEST_RE.fullmatch(supplied): return {"valid":False,"message":"Digest format is invalid."}
    valid=hmac.compare_digest(_digest(envelope),supplied)
    return {"valid":valid,"release_id":envelope.get("release_id"),"algorithm":"SHA-256","message":"Envelope integrity matches." if valid else "Envelope content does not match its integrity digest."}


@router.get("/releases")
def list_releases(user: dict = Depends(current_user)):
    con=_db()
    try:
        rows=con.execute("SELECT release_id,status,envelope_json,created_at FROM release_evaluations WHERE user_id=? ORDER BY created_at DESC LIMIT 50",(user["user_id"],)).fetchall()
        return {"releases":[{"release_id":r["release_id"],"status":r["status"],"envelope":json.loads(r["envelope_json"]),"created_at":r["created_at"]} for r in rows]}
    finally: con.close()


@router.post("/compare")
def compare_releases(body: CompareInput, user: dict = Depends(current_user)):
    baseline, candidate = _snapshot_dict(body.baseline), _snapshot_dict(body.candidate)
    if baseline["project"].casefold() != candidate["project"].casefold(): raise HTTPException(422,"Baseline and candidate must belong to the same project.")
    if baseline["version"] == candidate["version"] and baseline.get("commit_sha") == candidate.get("commit_sha"): raise HTTPException(422,"Choose two distinct releases or commits to compare.")
    bmap={_fingerprint(f):f for f in baseline["findings"]}; cmap={_fingerprint(f):f for f in candidate["findings"]}
    introduced=[]; resolved=[]; persistent=[]; changed=[]; attack_path_changes=[]
    for key, f in cmap.items():
        if key not in bmap: introduced.append(f)
        else:
            old=bmap[key]; persistent.append(f)
            if _severity(old)!=_severity(f) or _reachability(old)!=_reachability(f) or old.get("attack_path") != f.get("attack_path"):
                changed.append({"finding":f,"previous_severity":_severity(old),"current_severity":_severity(f),"previous_reachability":_reachability(old),"current_reachability":_reachability(f),"previous_attack_path":old.get("attack_path"),"current_attack_path":f.get("attack_path")})
            if old.get("attack_path") != f.get("attack_path") and (old.get("attack_path") or f.get("attack_path")):
                attack_path_changes.append({"finding":f,"previous":old.get("attack_path"),"current":f.get("attack_path")})
    for key,f in bmap.items():
        if key not in cmap: resolved.append(f)
    base_score,_=_risk_score(baseline["findings"]); cand_score,_=_risk_score(candidate["findings"])
    introduced_score,_=_risk_score(introduced); resolved_score,_=_risk_score(resolved)
    baseline_paths={str(f.get("attack_path")) for f in baseline["findings"] if f.get("attack_path")}
    candidate_paths={str(f.get("attack_path")) for f in candidate["findings"] if f.get("attack_path")}
    new_paths=sorted(candidate_paths-baseline_paths)
    reachable_new=sum(1 for f in introduced if _reachability(f)=="REACHABLE")
    high_new=sum(1 for f in introduced if _severity(f) in {"CRITICAL","HIGH"})
    unknown_new=sum(1 for f in introduced if _reachability(f)=="UNKNOWN")
    policy=None; reasons=[]; decision="REVIEW"
    con=_db()
    try:
        if body.policy_id:
            row=con.execute("SELECT * FROM release_policies WHERE policy_id=? AND user_id=?",(body.policy_id,user["user_id"])).fetchone()
            if not row: raise HTTPException(404,"Release policy not found.")
            policy=_policy(row)
        else:
            row=con.execute("SELECT * FROM release_policies WHERE user_id=? ORDER BY created_at LIMIT 1",(user["user_id"],)).fetchone()
            if row: policy=_policy(row)
        if policy:
            crit=sum(1 for f in candidate["findings"] if _severity(f)=="CRITICAL")
            high=sum(1 for f in candidate["findings"] if _severity(f)=="HIGH")
            unknown=sum(1 for f in candidate["findings"] if _reachability(f)=="UNKNOWN")
            if policy["block_critical"] and crit: reasons.append(f"Candidate contains {crit} critical finding(s).")
            if policy["block_high"] and high: reasons.append(f"Candidate contains {high} high finding(s).")
            if unknown>policy["max_unknown"]: reasons.append(f"Candidate has {unknown} findings with unknown reachability; policy limit is {policy['max_unknown']}.")
            if policy["require_checker"] and candidate["checker_status"]!="PASS": reasons.append(f"Candidate checker status is {candidate['checker_status']}.")
            if not candidate["dependency_analysis_complete"]: reasons.append("Candidate dependency analysis is incomplete.")
            decision="BLOCK" if reasons else ("PASS" if cand_score<=base_score else "REVIEW")
        else:
            reasons.append("No release policy is configured; a policy decision was not produced.")
        result={"comparison_id":str(uuid.uuid4()),"created_at":_now(),"project":candidate["project"],"baseline":{"version":baseline["version"],"commit_sha":baseline.get("commit_sha"),"risk_score":base_score,"finding_count":len(baseline["findings"])},"candidate":{"version":candidate["version"],"commit_sha":candidate.get("commit_sha"),"risk_score":cand_score,"finding_count":len(candidate["findings"])},"risk":{"baseline_score":base_score,"candidate_score":cand_score,"delta":cand_score-base_score,"direction":"INCREASED" if cand_score>base_score else "DECREASED" if cand_score<base_score else "UNCHANGED","method":"Evidence-weighted heuristic; severity and supplied reachability are weighted. Not a probability of breach."},"findings":{"introduced":introduced,"resolved":resolved,"persistent":persistent,"changed":changed,"counts":{"introduced":len(introduced),"resolved":len(resolved),"persistent":len(persistent),"changed":len(changed)}},"attack_paths":{"newly_observed":new_paths,"changed_paths":attack_path_changes,"new_reachable_findings":reachable_new},"remediation_validation":{"verified":sum(1 for f in candidate["findings"] if str(f.get("verification_status") or "").upper() in {"PASS","VERIFIED"}),"failed":sum(1 for f in candidate["findings"] if str(f.get("verification_status") or "").upper() in {"FAIL","FAILED"}),"pending":sum(1 for f in candidate["findings"] if f.get("remediation_status") and not f.get("verification_status")),"basis":"Reports verification states supplied by the upstream remediation/test workflow; ARENA does not claim to have executed those tests here."},"signals":{"new_high_or_critical":high_new,"new_unknown_reachability":unknown_new,"baseline_checker":baseline["checker_status"],"candidate_checker":candidate["checker_status"],"candidate_dependency_analysis_complete":candidate["dependency_analysis_complete"]},"decision":{"status":decision,"reasons":reasons,"policy":policy},"limitations":["Comparison is only as complete as the two supplied evidence snapshots.","Finding matching uses stable IDs where supplied; otherwise it uses a conservative fingerprint of advisory/rule, package, and file.","Risk score is an explainable prioritization heuristic, not an empirically calibrated breach probability.","Attack paths are reported only when present in supplied finding evidence; ARENA does not infer missing paths."]}
        con.execute("INSERT INTO release_comparisons VALUES (?,?,?,?,?,?,?)",(result["comparison_id"],user["user_id"],candidate["project"],baseline["version"],candidate["version"],json.dumps(result,separators=(",",":")),result["created_at"]))
        con.commit()
        return result
    finally: con.close()


@router.get("/comparisons")
def list_comparisons(user: dict = Depends(current_user)):
    con=_db()
    try:
        rows=con.execute("SELECT comparison_json FROM release_comparisons WHERE user_id=? ORDER BY created_at DESC LIMIT 30",(user["user_id"],)).fetchall()
        return {"comparisons":[json.loads(r["comparison_json"]) for r in rows]}
    finally: con.close()


@router.post("/links")
def link_release_report(body: ReleaseProjectLinkInput, user: dict = Depends(current_user)):
    """Explicitly link a saved release decision/comparison to a completed assessment."""
    import json
    from dependency_intelligence_routes import _resolve_completed_assessment_link

    user_id = str(user.get("user_id") or "")
    workspace_id = str(user.get("workspace_id") or "")
    if not user_id or not workspace_id:
        raise HTTPException(403, "Your account has no active workspace.")

    con = _db()
    try:
        if body.record_type == "release":
            row = con.execute(
                "SELECT envelope_json FROM release_evaluations WHERE release_id=? AND user_id=?",
                (body.record_id, user_id),
            ).fetchone()
        else:
            row = con.execute(
                "SELECT comparison_json FROM release_comparisons WHERE comparison_id=? AND user_id=?",
                (body.record_id, user_id),
            ).fetchone()
        if not row:
            raise HTTPException(404, "Saved release report was not found in your account.")
        payload = json.loads(row[0])
        subject_commit = ""
        if body.record_type == "release":
            subject_commit = str(((payload.get("subject") or {}).get("commit_sha") or "")).strip().lower()
        else:
            subject_commit = str(((payload.get("candidate") or {}).get("commit_sha") or "")).strip().lower()

        link = _resolve_completed_assessment_link(body.assessment_id, workspace_id)
        linked_commit = str(((link.get("source_metadata") or {}).get("commit_sha") or "")).strip().lower()
        if subject_commit and linked_commit and subject_commit != linked_commit:
            raise HTTPException(
                409,
                "The release report commit does not match the selected assessment's pinned GitHub commit. Link it to the matching assessment instead.",
            )
        if subject_commit and not linked_commit:
            raise HTTPException(
                409,
                "This release report contains a commit SHA, but the selected assessment has no pinned GitHub commit for verification.",
            )

        con.execute(
            """INSERT INTO release_project_links
               (record_type, record_id, user_id, workspace_id, assessment_id,
                project_id, identity_key, source_metadata_json, linked_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(record_type, record_id) DO UPDATE SET
                 user_id=excluded.user_id,
                 workspace_id=excluded.workspace_id,
                 assessment_id=excluded.assessment_id,
                 project_id=excluded.project_id,
                 identity_key=excluded.identity_key,
                 source_metadata_json=excluded.source_metadata_json,
                 linked_at=excluded.linked_at""",
            (
                body.record_type, body.record_id, user_id, workspace_id,
                body.assessment_id, link["project_id"], link["identity_key"],
                json.dumps(link.get("source_metadata"), separators=(",", ":")),
                _now(),
            ),
        )
        con.commit()
        return {"linked": True, "record_type": body.record_type, "record_id": body.record_id, "link": link}
    except HTTPException:
        con.rollback()
        raise
    except (TypeError, ValueError, sqlite3.Error) as exc:
        con.rollback()
        raise HTTPException(500, "Could not save the release report link.") from exc
    finally:
        con.close()


@router.delete("/links")
def unlink_release_report(body: ReleaseProjectLinkInput, user: dict = Depends(current_user)):
    user_id = str(user.get("user_id") or "")
    con = _db()
    try:
        cursor = con.execute(
            "DELETE FROM release_project_links WHERE record_type=? AND record_id=? AND user_id=?",
            (body.record_type, body.record_id, user_id),
        )
        con.commit()
        if not cursor.rowcount:
            raise HTTPException(404, "Release report link was not found.")
        return {"unlinked": True, "record_type": body.record_type, "record_id": body.record_id}
    finally:
        con.close()


@router.get("/links")
def list_release_report_links(user: dict = Depends(current_user)):
    con = _db()
    try:
        rows = con.execute(
            """SELECT record_type, record_id, assessment_id, project_id,
                      identity_key, source_metadata_json, linked_at
               FROM release_project_links
               WHERE user_id=? AND workspace_id=?
               ORDER BY linked_at DESC LIMIT 200""",
            (str(user.get("user_id") or ""), str(user.get("workspace_id") or "")),
        ).fetchall()
        return {"links": [
            {
                "record_type": row["record_type"],
                "record_id": row["record_id"],
                "assessment_id": row["assessment_id"],
                "project_id": row["project_id"],
                "identity_key": row["identity_key"],
                "source_metadata": json.loads(row["source_metadata_json"]) if row["source_metadata_json"] else None,
                "linked_at": row["linked_at"],
            }
            for row in rows
        ]}
    finally:
        con.close()
