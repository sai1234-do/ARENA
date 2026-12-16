import { API_BASE_URL } from "./config/api.js";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity, ArrowDownRight, ArrowRight, ArrowUpRight, BadgeCheck, BarChart3,
  Check, CheckCircle2, ChevronRight, CircleHelp, Clock3, Code2, Download,
  FileJson2, Fingerprint, GitCompareArrows, GitCommitHorizontal, Layers3,
  LockKeyhole, Plus, RefreshCw, ShieldAlert, ShieldCheck, Sparkles, Target,
  TrendingDown, TrendingUp, X, XCircle, Zap,
} from "lucide-react";
import "./ReleaseIntelligence.css";

const API = `${API_BASE_URL}/arena/release-intelligence`;
const EMPTY_GATE = { project_name: "", version: "", commit_sha: "", branch: "", critical_findings: 0, high_findings: 0, unknown_findings: 0, checker_status: "PASS", dependency_analysis_complete: true, evidence_reference: "" };
const EMPTY_FINDINGS = "[]";
const severityTone = (value = "UNKNOWN") => String(value).toLowerCase();

function Metric({ label, value, note, icon: Icon, tone = "cyan" }) {
  return <article className={`ri-metric ri-tone-${tone}`}><div className="ri-metric-top"><span>{label}</span><Icon size={17}/></div><strong>{value}</strong><small>{note}</small></article>;
}

function RiskGauge({ score = 0, label = "Candidate risk" }) {
  const safe = Math.max(0, Math.min(100, Number(score) || 0));
  return <div className="ri-gauge-wrap"><div className="ri-gauge" style={{ "--score": `${safe * 3.6}deg` }}><div className="ri-gauge-inner"><strong>{safe}</strong><span>/ 100</span></div></div><div className="ri-gauge-label"><b>{label}</b><small>Evidence-weighted score</small></div></div>;
}

export default function ReleaseIntelligence() {
  const token = sessionStorage.getItem("arena.auth.token");
  const headers = useMemo(() => ({ "Content-Type": "application/json", Authorization: `Bearer ${token || ""}` }), [token]);
  const [tab, setTab] = useState("overview");
  const [policies, setPolicies] = useState([]);
  const [policyId, setPolicyId] = useState("");
  const [releases, setReleases] = useState([]);
  const [comparisons, setComparisons] = useState([]);
  const [availableReports, setAvailableReports] = useState([]);
  const [releaseLinks, setReleaseLinks] = useState([]);
  const [linkRecordType, setLinkRecordType] = useState("comparison");
  const [linkRecordId, setLinkRecordId] = useState("");
  const [linkAssessmentId, setLinkAssessmentId] = useState("");
  const [gate, setGate] = useState(EMPTY_GATE);
  const [gateResult, setGateResult] = useState(null);
  const [baseline, setBaseline] = useState({ project: "", version: "", commit_sha: "", branch: "", checker_status: "NOT_RUN", dependency_analysis_complete: false, evidence_reference: "", findings: EMPTY_FINDINGS });
  const [candidate, setCandidate] = useState({ project: "", version: "", commit_sha: "", branch: "", checker_status: "NOT_RUN", dependency_analysis_complete: false, evidence_reference: "", findings: EMPTY_FINDINGS });
  const [comparison, setComparison] = useState(null);
  const [verifyText, setVerifyText] = useState("");
  const [verifyResult, setVerifyResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [policyDialog, setPolicyDialog] = useState(null);
  const [policyDraft, setPolicyDraft] = useState({ name: "", block_critical: true, block_high: true, max_unknown: 0, require_checker: true });
  const [policySaving, setPolicySaving] = useState(false);
  const [policyNameError, setPolicyNameError] = useState("");

  const load = useCallback(async () => {
    setError("");
    try {
      const [p, r, c, l, a] = await Promise.all([
        fetch(`${API}/policies`, { headers }), fetch(`${API}/releases`, { headers }), fetch(`${API}/comparisons`, { headers }),
        fetch(`${API}/links`, { headers }), fetch(`${API_BASE_URL}/arena/executive-report/available`, { headers }),
      ]);
      const [pd, rd, cd, ld, ad] = await Promise.all([p.json(), r.json(), c.json(), l.json(), a.json()]);
      if (!p.ok || !r.ok || !c.ok || !l.ok || !a.ok) throw new Error(pd.detail || rd.detail || cd.detail || ld.detail || ad.detail || "Could not load Release Intelligence.");
      setPolicies(pd.policies || []); setPolicyId(old => old || pd.policies?.[0]?.policy_id || "");
      setReleases(rd.releases || []); setComparisons(cd.comparisons || []);
      setReleaseLinks(ld.links || []); setAvailableReports(ad.reports || []);
      setLinkAssessmentId(old => old && ad.reports?.some(item => item.assessment_ids?.includes(old)) ? old : (ad.reports?.[0]?.assessment_ids?.[0] || ""));
      if (linkRecordType === "comparison" && cd.comparisons?.length) {
        setLinkRecordId(old => old && cd.comparisons.some(item => item.comparison_id === old) ? old : cd.comparisons[0].comparison_id);
      } else if (linkRecordType === "release" && rd.releases?.length) {
        setLinkRecordId(old => old && rd.releases.some(item => item.release_id === old) ? old : rd.releases[0].release_id);
      } else if (cd.comparisons?.length) {
        setLinkRecordType("comparison"); setLinkRecordId(cd.comparisons[0].comparison_id);
      } else if (rd.releases?.length) {
        setLinkRecordType("release"); setLinkRecordId(rd.releases[0].release_id);
      } else {
        setLinkRecordId("");
      }
    } catch (e) { setError(e.message); }
  }, [headers, linkRecordType]);
  useEffect(() => { load(); }, [load]);

  const updateGate = (key, value) => setGate(old => ({ ...old, [key]: value }));
  const updateSnapshot = (which, key, value) => (which === "baseline" ? setBaseline : setCandidate)(old => ({ ...old, [key]: value }));
  const parseFindings = value => {
    const parsed = JSON.parse(value || "[]");
    if (!Array.isArray(parsed)) throw new Error("Findings must be a JSON array.");
    return parsed;
  };
  const compare = async e => {
    e.preventDefault(); setBusy(true); setError(""); setNotice(""); setComparison(null);
    try {
      const payload = {
        policy_id: policyId || null,
        baseline: { ...baseline, findings: parseFindings(baseline.findings) },
        candidate: { ...candidate, findings: parseFindings(candidate.findings) },
      };
      const response = await fetch(`${API}/compare`, { method: "POST", headers, body: JSON.stringify(payload) });
      const data = await response.json(); if (!response.ok) throw new Error(data.detail || "Release comparison failed.");
      setComparison(data); setNotice("Comparison saved to your workspace history."); await load();
    } catch (e2) { setError(e2.message); } finally { setBusy(false); }
  };
  const evaluate = async e => {
    e.preventDefault(); setBusy(true); setError(""); setGateResult(null);
    try {
      const response = await fetch(`${API}/evaluate`, { method: "POST", headers, body: JSON.stringify({ ...gate, policy_id: policyId || null }) });
      const data = await response.json(); if (!response.ok) throw new Error(data.detail || "Release evaluation failed.");
      setGateResult(data.release); setNotice("Release envelope generated."); await load();
    } catch (e2) { setError(e2.message); } finally { setBusy(false); }
  };
  const openCreatePolicy = () => {
    setPolicyDraft({ name: `Production policy ${policies.length + 1}`, block_critical: true, block_high: true, max_unknown: 0, require_checker: true });
    setPolicyNameError(""); setPolicyDialog({ mode: "create", policyId: null });
  };
  const openEditPolicy = policy => {
    setPolicyDraft({ name: policy.name, block_critical: !!policy.block_critical, block_high: !!policy.block_high, max_unknown: Number(policy.max_unknown) || 0, require_checker: !!policy.require_checker });
    setPolicyNameError(""); setPolicyDialog({ mode: "edit", policyId: policy.policy_id });
  };
  const closePolicyDialog = () => { if (!policySaving) { setPolicyDialog(null); setPolicyNameError(""); } };
  const savePolicy = async e => {
    e.preventDefault();
    const name = policyDraft.name.replace(/\s+/g, " ").trim();
    if (name.length < 2) { setPolicyNameError("Enter at least 2 characters for the policy name."); return; }
    if (name.length > 80) { setPolicyNameError("Policy names must be 80 characters or fewer."); return; }
    if (!Number.isInteger(Number(policyDraft.max_unknown)) || Number(policyDraft.max_unknown) < 0 || Number(policyDraft.max_unknown) > 100000) { setPolicyNameError("Unknown finding limit must be a whole number from 0 to 100,000."); return; }
    setPolicySaving(true); setError(""); setPolicyNameError("");
    try {
      const editing = policyDialog.mode === "edit";
      const endpoint = editing ? `${API}/policies/${encodeURIComponent(policyDialog.policyId)}` : `${API}/policies`;
      const response = await fetch(endpoint, { method: editing ? "PUT" : "POST", headers, body: JSON.stringify({ ...policyDraft, name, max_unknown: Number(policyDraft.max_unknown) }) });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || (editing ? "Could not update policy." : "Could not create policy."));
      setPolicyId(data.policy.policy_id); setPolicyDialog(null); setNotice(editing ? "Policy changes saved." : "Policy created and selected.");
      await load();
    } catch (err) {
      const message = err.message || "Could not save policy.";
      if (/name|already exists|characters/i.test(message)) setPolicyNameError(message); else setError(message);
    } finally { setPolicySaving(false); }
  };
  useEffect(() => {
    if (!policyDialog) return;
    const onKeyDown = event => { if (event.key === "Escape" && !policySaving) closePolicyDialog(); };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [policyDialog, policySaving]);
  const verify = async e => {
    e.preventDefault(); setBusy(true); setError(""); setVerifyResult(null);
    try {
      const envelope = JSON.parse(verifyText);
      const r = await fetch(`${API}/verify`, { method: "POST", headers, body: JSON.stringify({ envelope }) });
      const d = await r.json(); if (!r.ok) throw new Error(d.detail || "Verification request failed."); setVerifyResult(d);
    } catch (e2) { setError(e2 instanceof SyntaxError ? "Envelope is not valid JSON." : e2.message); } finally { setBusy(false); }
  };
  const exportJson = value => {
    const blob = new Blob([JSON.stringify(value, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob); const a = document.createElement("a"); a.href = url; a.download = `arena-${value.comparison_id ? "release-delta" : "release-envelope"}-${value.comparison_id || value.release_id}.json`; a.click(); URL.revokeObjectURL(url);
  };
  const linkReleaseReport = async e => {
    e.preventDefault(); setBusy(true); setError(""); setNotice("");
    try {
      if (!linkRecordId || !linkAssessmentId) throw new Error("Select a saved release report and a completed project assessment.");
      const response = await fetch(`${API}/links`, { method: "POST", headers, body: JSON.stringify({ record_type: linkRecordType, record_id: linkRecordId, assessment_id: linkAssessmentId }) });
      const data = await response.json(); if (!response.ok) throw new Error(data.detail || "Could not link release report.");
      setNotice("Release report linked to the selected project. Refresh Executive Security Report to include it.");
      await load();
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };
  const unlinkReleaseReport = async link => {
    setBusy(true); setError(""); setNotice("");
    try {
      const response = await fetch(`${API}/links`, { method: "DELETE", headers, body: JSON.stringify({ record_type: link.record_type, record_id: link.record_id, assessment_id: link.assessment_id }) });
      const data = await response.json(); if (!response.ok) throw new Error(data.detail || "Could not unlink release report.");
      setNotice("Release report unlinked."); await load();
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };
  const linkCandidates = linkRecordType === "comparison"
    ? comparisons.map(item => ({ id: item.comparison_id, label: `${item.project}: ${item.baseline?.version || "baseline"} → ${item.candidate?.version || "candidate"}` }))
    : releases.map(item => ({ id: item.release_id, label: `${item.envelope?.subject?.project || "Release"} · ${item.envelope?.subject?.version || "unversioned"} · ${item.status}` }));
  const nav = [ ["overview", "Overview", Activity], ["compare", "Release delta", GitCompareArrows], ["policies", "Policies", ShieldCheck], ["verify", "Verify envelope", Fingerprint], ["links", "Executive links", FileJson2] ];

  return <main className="ri-page">
    <div className="ri-ambient ri-ambient-a"/><div className="ri-ambient ri-ambient-b"/>
    <header className="ri-header">
      <div className="ri-heading-block"><div className="ri-eyebrow"><span className="ri-eyebrow-pulse"/> RELEASE ENGINEERING <i/> INTELLIGENCE LAYER</div><h1>Release <span>Intelligence</span></h1><p>See what changed. Understand what became exploitable. Ship with evidence, not guesswork.</p></div>
      <div className="ri-header-status"><div className="ri-status-orb"><Sparkles size={21}/></div><div><b>INTELLIGENCE WORKSPACE</b><small>Evidence-led release analysis</small></div></div>
    </header>
    <section className="ri-commandbar"><div className="ri-command-left"><span className="ri-command-icon"><Layers3 size={17}/></span><div><b>Release control plane</b><small>{policies.length} policies <i/> {releases.length} gated releases <i/> {comparisons.length} comparisons</small></div></div><div className="ri-command-right"><label className="ri-policy-select"><ShieldCheck size={14}/><select value={policyId} onChange={e => setPolicyId(e.target.value)} aria-label="Active release policy">{policies.map(p => <option key={p.policy_id} value={p.policy_id}>{p.name}</option>)}</select></label><button className="ri-icon-button" onClick={load} title="Refresh workspace"><RefreshCw size={16}/></button></div></section>
    <nav className="ri-nav" aria-label="Release intelligence sections">{nav.map(([id,label,Icon]) => <button key={id} className={tab === id ? "active" : ""} onClick={() => {setTab(id);setError("");}}><Icon size={16}/>{label}{id === "compare" && <span className="ri-nav-new">CORE</span>}</button>)}</nav>
    {error && <div className="ri-alert ri-alert-error"><ShieldAlert size={17}/><span>{error}</span><button onClick={() => setError("")}><X size={15}/></button></div>}
    {notice && !error && <div className="ri-alert ri-alert-success"><CheckCircle2 size={16}/>{notice}<button onClick={() => setNotice("")}><X size={15}/></button></div>}

    {tab === "overview" && <>
      <section className="ri-overview-grid">
        <div className="ri-feature-card"><div className="ri-feature-glow"/><div className="ri-feature-content"><div className="ri-feature-label"><span><Zap size={14}/></span> FLAGSHIP CAPABILITY</div><h2>Release Delta<br/><em>Intelligence</em></h2><p>Compare two release evidence snapshots to isolate newly introduced risk, confirm resolved issues and surface attack-path changes.</p><button className="ri-primary" onClick={() => setTab("compare")}>Compare releases <ArrowRight size={16}/></button></div><div className="ri-feature-art" aria-hidden="true"><div className="ri-art-ring ri-ring-one"/><div className="ri-art-ring ri-ring-two"/><div className="ri-art-core"><GitCompareArrows size={34}/></div><div className="ri-art-node node-a"/><div className="ri-art-node node-b"/><div className="ri-art-node node-c"/><span className="ri-art-label label-a">BASELINE</span><span className="ri-art-label label-b">CANDIDATE</span></div></div>
        <div className="ri-side-metrics"><Metric label="POLICIES" value={policies.length} note="Governance profiles" icon={ShieldCheck} tone="violet"/><Metric label="RELEASE GATES" value={releases.length} note="Recorded decisions" icon={BadgeCheck} tone="cyan"/><Metric label="DELTA REVIEWS" value={comparisons.length} note="Release comparisons" icon={GitCompareArrows} tone="blue"/></div>
      </section>
      <section className="ri-insight-strip"><div className="ri-insight-icon"><CircleHelp size={18}/></div><div><b>What makes this different?</b><p>Traditional gates inspect a release in isolation. Delta Intelligence compares it with the previous release, so inherited issues don't get confused with newly introduced risk.</p></div><button onClick={() => setTab("compare")}>Start a comparison <ChevronRight size={16}/></button></section>
      <section className="ri-lower-grid"><div className="ri-panel"><div className="ri-panel-heading"><div><span className="ri-section-kicker">RECENT ACTIVITY</span><h3>Release comparisons</h3></div><button className="ri-text-button" onClick={() => setTab("compare")}>New comparison <ArrowRight size={14}/></button></div>{comparisons.length ? comparisons.slice(0,5).map(item => <button type="button" className="ri-activity-row ri-activity-button" key={item.comparison_id} onClick={() => { setComparison(item); setTab("compare"); setError(""); setNotice("Opened saved comparison report."); }} aria-label={`Open comparison report for ${item.project}, ${item.baseline?.version} to ${item.candidate?.version}`}><span className={`ri-activity-icon ${item.risk?.direction === "INCREASED" ? "risk-up" : "risk-down"}`}>{item.risk?.direction === "INCREASED" ? <TrendingUp size={15}/> : <TrendingDown size={15}/>}</span><span className="ri-activity-main"><b>{item.project} <small>{item.baseline?.version} → {item.candidate?.version}</small></b><span>{item.findings?.counts?.introduced || 0} introduced · {item.findings?.counts?.resolved || 0} resolved</span></span><strong className={`ri-delta-value ${item.risk?.delta > 0 ? "up" : "down"}`}>{item.risk?.delta > 0 ? "+" : ""}{item.risk?.delta ?? 0}</strong><span className="ri-activity-open">OPEN REPORT ↗</span></button>) : <div className="ri-empty"><GitCompareArrows size={23}/><b>No comparisons yet</b><span>Your release-to-release intelligence reports will appear here.</span></div>}</div>
      <div className="ri-panel ri-policy-card"><div className="ri-panel-heading"><div><span className="ri-section-kicker">ACTIVE GOVERNANCE</span><h3>Policy posture</h3></div><span className="ri-live-tag"><i/> ACTIVE</span></div>{policies.slice(0,2).map(p => <div className="ri-policy-row" key={p.policy_id}><div><b>{p.name}</b><span>{p.block_critical ? "Critical blocked" : "Critical allowed"} · {p.block_high ? "High blocked" : "High allowed"}</span></div><CheckCircle2 size={17}/></div>)}<button className="ri-secondary wide" onClick={() => setTab("policies")}>Manage policies <ArrowRight size={15}/></button></div></section>
      <section className="ri-panel ri-gate-panel"><div className="ri-panel-heading"><div><span className="ri-section-kicker">COMPATIBILITY MODE</span><h3>Single-release policy gate</h3><p>Keep the existing evidence-count evaluation and portable release envelope.</p></div><span className="ri-compat-tag">LEGACY + API</span></div><form onSubmit={evaluate} className="ri-form"><div className="ri-form-grid four"><label>Project<input required value={gate.project_name} onChange={e => updateGate("project_name",e.target.value)} placeholder="payments-api"/></label><label>Version<input required value={gate.version} onChange={e => updateGate("version",e.target.value)} placeholder="v2.4.0"/></label><label>Commit SHA<input value={gate.commit_sha} onChange={e => updateGate("commit_sha",e.target.value)} placeholder="Pinned commit"/></label><label>Branch<input value={gate.branch} onChange={e => updateGate("branch",e.target.value)} placeholder="main"/></label></div><div className="ri-form-grid four">{["critical_findings","high_findings","unknown_findings"].map(k=><label key={k}>{k.replace("_findings", "")}<input type="number" min="0" value={gate[k]} onChange={e => updateGate(k,Number(e.target.value))}/></label>)}<label>Checker status<select value={gate.checker_status} onChange={e => updateGate("checker_status",e.target.value)}><option>PASS</option><option>FAIL</option><option>NOT_RUN</option><option>BYPASSED</option></select></label></div><label className="ri-checkline"><input type="checkbox" checked={gate.dependency_analysis_complete} onChange={e => updateGate("dependency_analysis_complete",e.target.checked)}/> Dependency analysis completed</label><div className="ri-form-footer"><small><LockKeyhole size={13}/> Authenticated workspace · SHA-256 envelope</small><button className="ri-primary" disabled={busy}>{busy ? "Evaluating…" : "Evaluate release"}<ArrowRight size={15}/></button></div></form>{gateResult && <div className="ri-gate-result"><span className={gateResult.decision.status === "PASS" ? "pass" : "block"}>{gateResult.decision.status === "PASS" ? <CheckCircle2 size={17}/> : <XCircle size={17}/>} {gateResult.decision.status}</span><code>{gateResult.integrity.digest}</code><button onClick={() => exportJson(gateResult)}><Download size={14}/> Export envelope</button></div>}</section>
    </>}

    {tab === "compare" && <>
      <div className="ri-page-intro"><div><span className="ri-section-kicker">01 / CHANGE ANALYSIS</span><h2>Compare two releases</h2><p>Import machine-generated finding snapshots from your scanner, dependency analyzer or CI workflow.</p></div><div className="ri-intro-badge"><GitCompareArrows size={19}/><span>DELTA ENGINE</span></div></div>
      <form className="ri-compare-form" onSubmit={compare}>
        {[ ["baseline",baseline,"Baseline release","The previously approved version"], ["candidate",candidate,"Candidate release","The release you are evaluating"] ].map(([which,data,title,sub]) => <section className={`ri-snapshot-card ${which}`} key={which}><div className="ri-snapshot-head"><div className="ri-snapshot-symbol">{which === "baseline" ? <GitCommitHorizontal size={19}/> : <Target size={19}/>}</div><div><span>{which === "baseline" ? "REFERENCE POINT" : "PROPOSED CHANGE"}</span><h3>{title}</h3><p>{sub}</p></div><b className="ri-snapshot-step">{which === "baseline" ? "A" : "B"}</b></div><div className="ri-form-grid two"><label>Project name<input required value={data.project} onChange={e => updateSnapshot(which,"project",e.target.value)} placeholder="payments-api"/></label><label>Release version<input required value={data.version} onChange={e => updateSnapshot(which,"version",e.target.value)} placeholder={which === "baseline" ? "v2.3.0" : "v2.4.0"}/></label><label>Commit SHA<input value={data.commit_sha} onChange={e => updateSnapshot(which,"commit_sha",e.target.value)} placeholder="Optional pinned commit"/></label><label>Branch<input value={data.branch} onChange={e => updateSnapshot(which,"branch",e.target.value)} placeholder="main"/></label></div><label className="ri-json-field">Finding evidence <span>JSON array · stable finding_id/advisory_id recommended</span><textarea required spellCheck="false" value={data.findings} onChange={e => updateSnapshot(which,"findings",e.target.value)} placeholder={'[\n  {"finding_id":"CVE-2026-1234|requests|src/api.py","title":"Example advisory","package":"requests","severity":"HIGH","reachability":"REACHABLE","attack_path":"Public API → handler → vulnerable package","evidence_refs":["assessment:123"]}\n]'}/></label><div className="ri-form-grid two"><label>Checker status<select value={data.checker_status} onChange={e => updateSnapshot(which,"checker_status",e.target.value)}><option>PASS</option><option>FAIL</option><option>NOT_RUN</option><option>BYPASSED</option></select></label><label>Evidence reference<input value={data.evidence_reference} onChange={e => updateSnapshot(which,"evidence_reference",e.target.value)} placeholder="Assessment ID / CI run URL"/></label></div><label className="ri-checkline"><input type="checkbox" checked={data.dependency_analysis_complete} onChange={e => updateSnapshot(which,"dependency_analysis_complete",e.target.checked)}/> Dependency analysis completed for this snapshot</label></section>)}
        <div className="ri-compare-actions"><div><b>Evidence in. Explainable delta out.</b><small>Finding identity is matched using stable IDs or a conservative fingerprint.</small></div><button className="ri-primary" disabled={busy}>{busy ? "Analyzing releases…" : "Run delta analysis"}<ArrowRight size={16}/></button></div>
      </form>
      {comparison && <section className="ri-results"><div className="ri-results-header"><div><span className="ri-section-kicker">COMPARISON REPORT · {comparison.comparison_id.slice(0,8)}</span><h2>{comparison.project} <span>{comparison.baseline.version} → {comparison.candidate.version}</span></h2></div><button className="ri-secondary" onClick={() => exportJson(comparison)}><Download size={15}/> Export report</button></div><div className="ri-results-hero"><RiskGauge score={comparison.risk.candidate_score}/><div className="ri-risk-delta"><span>RISK CHANGE</span><strong className={comparison.risk.delta > 0 ? "up" : comparison.risk.delta < 0 ? "down" : "flat"}>{comparison.risk.delta > 0 ? "+" : ""}{comparison.risk.delta}</strong><small>{comparison.risk.direction.toLowerCase()} vs baseline · {comparison.risk.baseline_score} → {comparison.risk.candidate_score}</small><div className={`ri-decision-chip ${comparison.decision.status.toLowerCase()}`}>{comparison.decision.status === "PASS" ? <CheckCircle2 size={15}/> : comparison.decision.status === "BLOCK" ? <XCircle size={15}/> : <CircleHelp size={15}/>} {comparison.decision.status === "REVIEW" ? "REVIEW REQUIRED" : comparison.decision.status}</div></div><div className="ri-result-summary"><b>{comparison.findings.counts.introduced} new findings</b><p>{comparison.attack_paths.new_reachable_findings} newly introduced findings are marked reachable. {comparison.attack_paths.newly_observed.length} new attack-path references were supplied.</p></div></div><div className="ri-delta-metrics"><Metric label="INTRODUCED" value={comparison.findings.counts.introduced} note="Only in candidate" icon={Plus} tone="rose"/><Metric label="RESOLVED" value={comparison.findings.counts.resolved} note="No longer observed" icon={Check} tone="green"/><Metric label="PERSISTENT" value={comparison.findings.counts.persistent} note="Present in both" icon={Layers3} tone="blue"/><Metric label="CHANGED" value={comparison.findings.counts.changed} note="Severity / reachability" icon={Activity} tone="violet"/></div><div className="ri-panel"><div className="ri-panel-heading"><div><span className="ri-section-kicker">NEW EXPOSURE</span><h3>Introduced findings</h3></div><span className="ri-count-pill">{comparison.findings.introduced.length} findings</span></div>{comparison.findings.introduced.length ? comparison.findings.introduced.map((f,i)=><div className="ri-finding-row" key={`${f.finding_id || f.advisory_id || f.title}-${i}`}><span className={`ri-severity ${severityTone(f.severity)}`}>{f.severity || "UNKNOWN"}</span><div><b>{f.title}</b><small>{f.package || f.file || "Unmapped component"} · {f.reachability || "UNKNOWN"} reachability</small>{f.attack_path && <p><Target size={12}/> {f.attack_path}</p>}</div><span className="ri-finding-arrow"><ArrowUpRight size={16}/></span></div>) : <div className="ri-empty compact"><CheckCircle2 size={20}/><b>No newly introduced findings in supplied evidence</b></div>}</div><div className="ri-panel ri-remediation-panel"><div className="ri-panel-heading"><div><span className="ri-section-kicker">FIX VERIFICATION SIGNALS</span><h3>Remediation evidence</h3><p>Verification states reported by the upstream remediation and test workflow.</p></div><BadgeCheck size={21}/></div><div className="ri-remediation-stats"><div><b>{comparison.remediation_validation.verified}</b><span>Verified</span></div><div><b>{comparison.remediation_validation.pending}</b><span>Pending verification</span></div><div><b>{comparison.remediation_validation.failed}</b><span>Failed verification</span></div></div><small className="ri-remediation-note">{comparison.remediation_validation.basis}</small></div><div className="ri-limitations"><CircleHelp size={15}/><div><b>Interpretation limits</b>{comparison.limitations.map((v,i)=><p key={i}>{v}</p>)}</div></div></section>}
    </>}

    {tab === "links" && <section className="ri-panel ri-policy-page">
      <div className="ri-panel-heading"><div><span className="ri-section-kicker">04 / EXECUTIVE REPORT INTEGRATION</span><h2>Link release evidence</h2><p>Explicitly associate a saved release decision or comparison with a completed project assessment. ARENA rejects mismatched pinned commit SHAs.</p></div><FileJson2 size={24}/></div>
      <form className="ri-policy-form" onSubmit={linkReleaseReport}>
        <label className="ri-policy-name-field">Report type<select value={linkRecordType} onChange={e => {setLinkRecordType(e.target.value);setLinkRecordId("");}}><option value="comparison">Release comparison</option><option value="release">Single release decision</option></select></label>
        <label className="ri-policy-name-field">Saved report<select value={linkRecordId} onChange={e => setLinkRecordId(e.target.value)}><option value="">Select a saved report</option>{linkCandidates.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}</select></label>
        <label className="ri-policy-name-field">Completed project assessment<select value={linkAssessmentId} onChange={e => setLinkAssessmentId(e.target.value)}><option value="">Select a project</option>{availableReports.map(item => item.assessment_ids?.map(id => <option key={`${item.project_id}-${id}`} value={id}>{item.filename} · {item.source_metadata?.repository || "ZIP project"} · {id.slice(0,8)}</option>))}</select><small>Only assessments available in your authenticated workspace are listed.</small></label>
        <div className="ri-policy-modal-actions"><button className="ri-primary" disabled={busy || !linkRecordId || !linkAssessmentId}>{busy ? "Linking…" : "Link to Executive Report"}<ArrowRight size={15}/></button></div>
      </form>
      <div className="ri-panel-heading" style={{marginTop:28}}><div><span className="ri-section-kicker">SAVED ASSOCIATIONS</span><h3>Linked release reports</h3></div><span className="ri-count-pill">{releaseLinks.length} links</span></div>
      {releaseLinks.length ? releaseLinks.map(link => <article className="ri-policy-item" key={`${link.record_type}-${link.record_id}`}><div className="ri-policy-item-icon"><GitCompareArrows size={18}/></div><div className="ri-policy-item-main"><b>{link.record_type === "comparison" ? "Release comparison" : "Release decision"} · {link.record_id.slice(0,8)}</b><small>{availableReports.find(item => item.assessment_ids?.includes(link.assessment_id))?.filename || link.project_id} · linked {link.linked_at ? new Date(link.linked_at).toLocaleString() : "recently"}</small></div><button className="ri-secondary" disabled={busy} onClick={() => unlinkReleaseReport(link)}>Unlink</button></article>) : <div className="ri-empty"><FileJson2 size={22}/><b>No release reports linked</b><span>Link a saved release decision or comparison to include it in an Executive Security Report.</span></div>}
    </section>}

    {tab === "policies" && <section className="ri-panel ri-policy-page"><div className="ri-panel-heading"><div><span className="ri-section-kicker">02 / RELEASE GOVERNANCE</span><h2>Policy controls</h2><p>Set the conditions that a release must satisfy. Policies are scoped to your signed-in workspace.</p></div><button className="ri-primary" onClick={openCreatePolicy} disabled={busy}><Plus size={15}/> New policy</button></div>{policies.map(p => <article className={`ri-policy-item ${policyId === p.policy_id ? "selected" : ""}`} key={p.policy_id}><div className="ri-policy-item-icon"><ShieldCheck size={19}/></div><div className="ri-policy-item-main"><b>{p.name}</b><small>{p.block_critical ? "Block critical" : "Critical allowed"} · {p.block_high ? "Block high" : "High allowed"} · Unknown limit {p.max_unknown} · Checker {p.require_checker ? "required" : "optional"}</small><small className="ri-policy-updated">Updated {p.updated_at ? new Date(p.updated_at).toLocaleString() : "—"}</small></div>{policyId === p.policy_id ? <span className="ri-current-policy"><Check size={13}/> ACTIVE</span> : <button className="ri-secondary" onClick={() => {setPolicyId(p.policy_id);setNotice(`${p.name} selected as active policy.`);}}>Set active</button>}<button className="ri-secondary ri-policy-edit" onClick={() => openEditPolicy(p)} aria-label={`Edit ${p.name}`}><Code2 size={14}/> Edit</button></article>)}</section>}

    {tab === "verify" && <section className="ri-verify-layout"><div className="ri-panel"><div className="ri-panel-heading"><div><span className="ri-section-kicker">03 / SUPPLY-CHAIN PROOF</span><h2>Verify a release envelope</h2><p>Check whether the envelope content still matches its SHA-256 integrity digest.</p></div><Fingerprint size={25}/></div><form onSubmit={verify} className="ri-verify-form"><label className="ri-json-field">Release envelope JSON<textarea required spellCheck="false" value={verifyText} onChange={e => setVerifyText(e.target.value)} placeholder="Paste the complete ARENA release envelope here…"/></label><button className="ri-primary" disabled={busy || !verifyText.trim()}>{busy ? "Verifying…" : "Verify integrity"}<ArrowRight size={15}/></button></form>{verifyResult && <div className={`ri-verify-result ${verifyResult.valid ? "valid" : "invalid"}`}>{verifyResult.valid ? <CheckCircle2 size={22}/> : <XCircle size={22}/>}<div><b>{verifyResult.valid ? "Integrity check passed" : "Integrity check failed"}</b><p>{verifyResult.message}</p><small>{verifyResult.algorithm || "SHA-256"} · {verifyResult.release_id || "Unidentified envelope"}</small></div></div>}</div><aside className="ri-verify-note"><LockKeyhole size={19}/><b>What this proves</b><p>The digest detects accidental or unauthorized content changes when compared with the supplied digest.</p><p>It does not authenticate the issuer or prove the release is safe. That requires a digital signature and trusted identity verification.</p></aside></section>}

    {policyDialog && <div className="ri-modal-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget) closePolicyDialog(); }}><section className="ri-policy-modal" role="dialog" aria-modal="true" aria-labelledby="ri-policy-modal-title"><div className="ri-policy-modal-head"><div><span className="ri-section-kicker">RELEASE GOVERNANCE</span><h2 id="ri-policy-modal-title">{policyDialog.mode === "edit" ? "Edit policy" : "Create policy"}</h2><p>Define the release conditions enforced by this workspace.</p></div><button type="button" className="ri-icon-button" onClick={closePolicyDialog} disabled={policySaving} aria-label="Close policy dialog"><X size={17}/></button></div><form onSubmit={savePolicy} className="ri-policy-form"><label className="ri-policy-name-field">Policy name<input autoFocus value={policyDraft.name} maxLength={80} onChange={event => {setPolicyDraft(old => ({...old, name: event.target.value}));setPolicyNameError("");}} placeholder="e.g. Production strict" required aria-invalid={!!policyNameError}/><small>{policyDraft.name.length}/80 characters · Names must be unique in this workspace.</small></label>{policyNameError && <div className="ri-field-error" role="alert">{policyNameError}</div>}<div className="ri-policy-rules"><label className="ri-policy-toggle"><span><b>Block critical findings</b><small>Prevent releases containing any critical findings.</small></span><input type="checkbox" checked={policyDraft.block_critical} onChange={event => setPolicyDraft(old => ({...old, block_critical: event.target.checked}))}/></label><label className="ri-policy-toggle"><span><b>Block high findings</b><small>Prevent releases containing any high-severity findings.</small></span><input type="checkbox" checked={policyDraft.block_high} onChange={event => setPolicyDraft(old => ({...old, block_high: event.target.checked}))}/></label><label className="ri-policy-toggle"><span><b>Require checker PASS</b><small>Reject FAIL, NOT_RUN and BYPASSED checker outcomes.</small></span><input type="checkbox" checked={policyDraft.require_checker} onChange={event => setPolicyDraft(old => ({...old, require_checker: event.target.checked}))}/></label><label className="ri-policy-limit"><span><b>Maximum unknown findings</b><small>Allow up to this number of findings with unknown reachability.</small></span><input type="number" min="0" max="100000" step="1" value={policyDraft.max_unknown} onChange={event => setPolicyDraft(old => ({...old, max_unknown: event.target.value}))}/></label></div><div className="ri-policy-preview"><ShieldCheck size={16}/><span><b>Policy preview</b><small>{policyDraft.block_critical ? "Critical blocked" : "Critical allowed"} · {policyDraft.block_high ? "High blocked" : "High allowed"} · {policyDraft.max_unknown === "" ? "Limit not set" : `${policyDraft.max_unknown} unknown allowed`} · Checker {policyDraft.require_checker ? "required" : "optional"}</small></span></div><div className="ri-policy-modal-actions"><button type="button" className="ri-secondary" onClick={closePolicyDialog} disabled={policySaving}>Cancel</button><button type="submit" className="ri-primary" disabled={policySaving}>{policySaving ? "Saving…" : policyDialog.mode === "edit" ? "Save changes" : "Create policy"}<ArrowRight size={15}/></button></div></form></section></div>}

    <footer className="ri-footer"><span>ARENA / RELEASE INTELLIGENCE</span><span>Evidence-led decisions <i/> Explainable risk <i/> Auditable outputs</span></footer>
  </main>;
}
