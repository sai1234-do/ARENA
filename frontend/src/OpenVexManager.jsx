import { API_BASE_URL } from "./config/api.js";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity, ArrowDownToLine, ArrowLeft, ArrowRight, CheckCircle2, Clock3,
  Copy, FileJson2, FilePlus2, FileText, History, Loader2, Plus, RefreshCw,
  Search, ShieldCheck, Trash2, X, Link2, Database,
} from "lucide-react";
import "./OpenVexManager.css";

const API = `${API_BASE_URL}/arena/openvex`;
const STATUSES = [
  ["under_investigation", "Under investigation"],
  ["affected", "Affected"],
  ["not_affected", "Not affected"],
  ["fixed", "Fixed"],
];
const JUSTIFICATIONS = [
  ["component_not_present", "Component is not present"],
  ["vulnerable_code_not_present", "Vulnerable code is not present"],
  ["vulnerable_code_not_in_execute_path", "Vulnerable code is not in the execution path"],
  ["vulnerable_code_cannot_be_controlled_by_adversary", "Vulnerable code cannot be controlled by an adversary"],
  ["inline_mitigations_already_exist", "Inline mitigations already exist"],
];
const blankStatement = () => ({
  vulnerability: { name: "", description: "", aliases: [] },
  products: [{ "@id": "" }], status: "under_investigation",
  justification: "", impact_statement: "", action_statement: "", status_notes: "", supplier: "",
});
const dateLabel = value => value ? new Date(value).toLocaleString() : "—";
const humanState = value => String(value || "DRAFT").replaceAll("_", " ").toLowerCase().replace(/\b\w/g, c => c.toUpperCase());

function Metric({ label, value, icon: Icon, note }) {
  return <article className="ovx-metric"><div><span>{label}</span><Icon size={17}/></div><strong>{value}</strong><small>{note}</small></article>;
}

export default function OpenVexManager() {
  const token = sessionStorage.getItem("arena.auth.token");
  const headers = useMemo(() => ({ "Content-Type": "application/json", Authorization: `Bearer ${token || ""}` }), [token]);
  const [summary, setSummary] = useState(null);
  const [documents, setDocuments] = useState([]);
  const [selected, setSelected] = useState(null);
  const [revisions, setRevisions] = useState([]);
  const [mode, setMode] = useState("overview");
  const [query, setQuery] = useState("");
  const [draft, setDraft] = useState({ title: "", role: "Document Creator", change_note: "Initial draft", statements: [blankStatement()] });
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [validation, setValidation] = useState(null);
  const [evidenceSources, setEvidenceSources] = useState({ dependency_analyses: [], security_assessments: [] });
  const [evidenceLinks, setEvidenceLinks] = useState([]);
  const [evidenceStatementIndex, setEvidenceStatementIndex] = useState("0");
  const [evidenceSourceType, setEvidenceSourceType] = useState("dependency_analysis");
  const [evidenceSourceId, setEvidenceSourceId] = useState("");
  const [advisoryIndex, setAdvisoryIndex] = useState("0");
  const [evidenceNote, setEvidenceNote] = useState("");
  const [workflow, setWorkflow] = useState(null);
  const [workflowEvents, setWorkflowEvents] = useState([]);
  const [publicPath, setPublicPath] = useState("");
  const [workspaceRole, setWorkspaceRole] = useState("owner");

  const load = useCallback(async () => {
    setLoading(true); setError("");
    try {
      const [s, d, me] = await Promise.all([
        fetch(`${API}/summary`, { headers }),
        fetch(`${API}/documents`, { headers }),
        fetch(`${API_BASE_URL}/arena/auth/me`, { headers }),
      ]);
      const [sd, dd, md] = await Promise.all([s.json(), d.json(), me.json()]);
      if (!s.ok || !d.ok || !me.ok) throw new Error(sd.detail?.message || sd.detail || dd.detail?.message || dd.detail || md.detail || "Could not load OpenVEX workspace.");
      setSummary(sd); setDocuments(dd.documents || []);
      setWorkspaceRole(md.user?.workspace_role || "owner");
    } catch (e) { setError(e.message || "Could not connect to OpenVEX."); }
    finally { setLoading(false); }
  }, [headers]);
  useEffect(() => { load(); }, [load]);

  const openDocument = async id => {
    setBusy(true); setError(""); setNotice(""); setValidation(null);
    try {
      const [r, h, e, sources, w] = await Promise.all([
        fetch(`${API}/documents/${encodeURIComponent(id)}`, { headers }),
        fetch(`${API}/documents/${encodeURIComponent(id)}/revisions`, { headers }),
        fetch(`${API}/documents/${encodeURIComponent(id)}/evidence`, { headers }),
        fetch(`${API}/evidence/sources`, { headers }),
        fetch(`${API}/documents/${encodeURIComponent(id)}/workflow`, { headers }),
      ]);
      const [rd, hd, ed, sd, wd] = await Promise.all([r.json(), h.json(), e.json(), sources.json(), w.json()]);
      if (!r.ok || !h.ok || !e.ok || !sources.ok || !w.ok) throw new Error(rd.detail || hd.detail || ed.detail || sd.detail || wd.detail || "Could not open this document.");
      setSelected(rd.document); setRevisions(hd.revisions || []); setEvidenceLinks(ed.evidence || []);
      setEvidenceSources(sd); setWorkflow(wd.workflow || null); setWorkflowEvents(wd.events || []);
      setPublicPath(wd.workflow?.public_id ? `${API}/public/${wd.workflow.public_id}.json` : "");
      if (sd.dependency_analyses?.length) {
        setEvidenceSourceType("dependency_analysis");
        setEvidenceSourceId(sd.dependency_analyses[0].source_id);
      } else if (sd.security_assessments?.length) {
        setEvidenceSourceType("security_assessment");
        setEvidenceSourceId(sd.security_assessments[0].assessment_id);
      } else {
        setEvidenceSourceId("");
      }
      setMode("detail");
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  };
  const startNew = () => {
    setSelected(null); setValidation(null); setDraft({ title: "", role: "Document Creator", change_note: "Initial draft", statements: [blankStatement()] }); setError(""); setNotice(""); setMode("editor");
  };
  const startEdit = () => {
    const doc = selected?.openvex;
    if (!doc) return;
    setDraft({ title: selected.title, role: doc.role || "Document Creator", change_note: "Updated draft", statements: (doc.statements || []).map(s => ({
      vulnerability: { name: s.vulnerability?.name || "", description: s.vulnerability?.description || "", aliases: s.vulnerability?.aliases || [] },
      products: (s.products || []).map(p => ({ "@id": p["@id"] || "" })), status: s.status || "under_investigation",
      justification: s.justification || "", impact_statement: s.impact_statement || "", action_statement: s.action_statement || "", status_notes: s.status_notes || "", supplier: s.supplier || "",
    })) });
    setMode("editor"); setError(""); setNotice(""); setValidation(null);
  };
  const updateStatement = (index, key, value) => setDraft(old => ({ ...old, statements: old.statements.map((s, i) => i === index ? ({ ...s, [key]: value }) : s) }));
  const updateVulnerability = (index, key, value) => setDraft(old => ({ ...old, statements: old.statements.map((s, i) => i === index ? ({ ...s, vulnerability: { ...s.vulnerability, [key]: value } }) : s) }));
  const save = async event => {
    event.preventDefault(); setBusy(true); setError(""); setNotice(""); setValidation(null);
    const body = { ...draft, title: draft.title.trim(), statements: draft.statements.map(s => ({
      ...s, justification: s.justification || null, impact_statement: s.impact_statement.trim() || null,
      action_statement: s.action_statement.trim() || null, status_notes: s.status_notes.trim() || null,
      supplier: s.supplier.trim() || null, vulnerability: { ...s.vulnerability, aliases: s.vulnerability.aliases.filter(Boolean) },
      products: s.products.filter(p => p["@id"].trim()).map(p => ({ "@id": p["@id"].trim() })),
    })) };
    try {
      const editing = Boolean(selected?.document_id);
      const response = await fetch(editing ? `${API}/documents/${encodeURIComponent(selected.document_id)}` : `${API}/documents`, { method: editing ? "PUT" : "POST", headers, body: JSON.stringify(body) });
      const data = await response.json();
      if (!response.ok) {
        const detail = data.detail;
        if (detail?.errors) throw new Error(detail.errors.join(" "));
        throw new Error(detail?.message || detail || "Could not save OpenVEX document.");
      }
      setNotice(editing ? "Draft updated and revision recorded." : "OpenVEX draft created.");
      await load(); await openDocument(data.document.document_id);
    } catch (e) { setError(typeof e.message === "string" ? e.message : "Please review the document fields."); }
    finally { setBusy(false); }
  };
  const validate = async () => {
    if (!selected?.document_id) return;
    setBusy(true); setError(""); setValidation(null);
    try { const r = await fetch(`${API}/documents/${encodeURIComponent(selected.document_id)}/validate`, { method: "POST", headers }); const d = await r.json(); if (!r.ok) throw new Error(d.detail || "Validation failed."); setValidation(d); }
    catch (e) { setError(e.message); } finally { setBusy(false); }
  };
  const attachEvidence = async () => {
    if (!selected?.document_id || !evidenceSourceId) return;
    setBusy(true); setError(""); setNotice("");
    const body = { source_type: evidenceSourceType, source_id: evidenceSourceId, note: evidenceNote || null };
    if (evidenceSourceType === "dependency_analysis") body.advisory_index = Number(advisoryIndex);
    try {
      const r = await fetch(`${API}/documents/${encodeURIComponent(selected.document_id)}/statements/${Number(evidenceStatementIndex)}/evidence`, {
        method: "POST", headers, body: JSON.stringify(body),
      });
      const d = await r.json();
      if (!r.ok) throw new Error(d.detail?.message || d.detail || "Could not link evidence.");
      const refreshed = await fetch(`${API}/documents/${encodeURIComponent(selected.document_id)}/evidence`, { headers });
      const payload = await refreshed.json();
      if (!refreshed.ok) throw new Error(payload.detail || "Evidence was linked, but the list could not be refreshed.");
      setEvidenceLinks(payload.evidence || []);
      setEvidenceNote("");
      setNotice("Evidence linked privately. The OpenVEX status was not changed.");
    } catch (e) { setError(typeof e.message === "string" ? e.message : "Could not link evidence."); }
    finally { setBusy(false); }
  };
  const runWorkflowAction = async (action, body = null) => {
    if (!selected?.document_id) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const response = await fetch(`${API}/documents/${encodeURIComponent(selected.document_id)}/${action}`, {
        method: "POST", headers, ...(body ? { body: JSON.stringify(body) } : {}),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail?.message || data.detail || `Could not ${action.replaceAll("_", " ")}.`);
      if (action === "publish" && data.public_json_path) {
        setPublicPath(`${API}/public/${data.public_id}.json`);
      }
      setNotice({
        submit: "Document submitted for independent review. Editing and evidence changes are now locked.",
        approve: "Disclosure approved. The workspace owner can now publish it.",
        reject: "Disclosure rejected. The draft can be revised and resubmitted.",
        publish: "Disclosure published. Its public OpenVEX JSON endpoint is now available.",
        withdraw: "Public disclosure withdrawn. Its public endpoint is no longer available.",
      }[action] || "Workflow updated.");
      await load();
      await openDocument(selected.document_id);
    } catch (e) { setError(typeof e.message === "string" ? e.message : "Workflow action failed."); }
    finally { setBusy(false); }
  };
  const rejectForReview = () => {
    const reason = window.prompt("Why is this disclosure being rejected? (minimum 5 characters)");
    if (reason && reason.trim().length >= 5) runWorkflowAction("reject", { reason: reason.trim() });
  };
  const inviteReviewer = async () => {
    const email = window.prompt("Enter the reviewer's email address:");
    if (!email) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const response = await fetch(`${API}/team/invitations`, {
        method: "POST", headers, body: JSON.stringify({ email }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail?.message || data.detail || "Could not create reviewer invitation.");
      const inviteUrl = `${window.location.origin}${data.invite_url}`;
      setNotice(`Reviewer invitation created for ${data.email}. It expires in 7 days.`);
      window.prompt("Copy this one-time reviewer invitation link and share it with the invited person:", inviteUrl);
    } catch (e) { setError(typeof e.message === "string" ? e.message : "Could not invite reviewer."); }
    finally { setBusy(false); }
  };
  const sourceOptions = evidenceSourceType === "dependency_analysis"
    ? (evidenceSources.dependency_analyses || []).map(x => ({ id: x.source_id, label: `${x.filename} · ${x.advisory_count} advisories` }))
    : (evidenceSources.security_assessments || []).map(x => ({ id: x.assessment_id, label: `${x.filename} · ${x.result_status || x.status}` }));

  const duplicate = async id => {
    setBusy(true); setError("");
    try { const r = await fetch(`${API}/documents/${encodeURIComponent(id)}/duplicate`, { method: "POST", headers }); const d = await r.json(); if (!r.ok) throw new Error(d.detail || "Could not duplicate document."); await load(); await openDocument(d.document_id); setNotice("A new draft copy was created."); }
    catch (e) { setError(e.message); } finally { setBusy(false); }
  };
  const exportJson = async id => {
    setBusy(true); setError("");
    try { const r = await fetch(`${API}/documents/${encodeURIComponent(id)}/export`, { headers }); const d = await r.json(); if (!r.ok) throw new Error(d.detail?.message || d.detail || "Could not export OpenVEX JSON."); const blob = new Blob([JSON.stringify(d, null, 2)], { type: "application/json" }); const url = URL.createObjectURL(blob); const a = document.createElement("a"); a.href = url; a.download = `${(selected?.title || "arena-openvex").replace(/[^a-z0-9._-]+/gi, "-")}.openvex.json`; a.click(); URL.revokeObjectURL(url); }
    catch (e) { setError(e.message); } finally { setBusy(false); }
  };
  const filtered = documents.filter(d => `${d.title} ${d.state} ${d.document_id}`.toLowerCase().includes(query.toLowerCase()));
  const states = summary?.states || {};

  return <main className="ovx-page">
    <div className="ovx-ambient ovx-ambient-one"/><div className="ovx-ambient ovx-ambient-two"/>
    <header className="ovx-header"><div><div className="ovx-eyebrow"><span/> SUPPLY-CHAIN TRANSPARENCY <i/> OPENVEX STANDARD</div><h1>OpenVEX <em>Management</em></h1><p>Create, validate, version and export vulnerability exploitability statements with evidence-aware status reporting.</p></div><div className="ovx-header-meta"><span className="ovx-standard"><FileJson2 size={15}/> SPECIFICATION v0.2.0</span><span className="ovx-private"><ShieldCheck size={14}/> PRIVATE WORKSPACE</span></div></header>
    {error && <div className="ovx-alert error" role="alert"><X size={16}/>{error}<button onClick={() => setError("")} aria-label="Dismiss error"><X size={14}/></button></div>}
    {notice && <div className="ovx-alert success" role="status"><CheckCircle2 size={16}/>{notice}<button onClick={() => setNotice("")} aria-label="Dismiss notice"><X size={14}/></button></div>}
    {mode === "overview" && <>
      <section className="ovx-metrics"><Metric label="TOTAL DOCUMENTS" value={summary?.total_documents ?? "—"} icon={FileText} note="Saved in this workspace"/><Metric label="STATEMENTS" value={summary?.total_statements ?? "—"} icon={Activity} note="Across all documents"/><Metric label="DRAFTS" value={states.DRAFT ?? "—"} icon={FilePlus2} note="Not submitted for review"/><Metric label="PUBLISHED" value={states.PUBLISHED ?? "—"} icon={ShieldCheck} note="Publications are not enabled yet"/></section>
      <section className="ovx-panel"><div className="ovx-panel-head"><div><span className="ovx-kicker">DOCUMENT CONTROL</span><h2>Vulnerability statements</h2><p>Manage the official OpenVEX documents created by your workspace.</p></div>{workspaceRole !== "reviewer" && <button className="ovx-primary" onClick={startNew}><Plus size={16}/> Create document</button>}</div>
        <div className="ovx-toolbar"><label className="ovx-search"><Search size={16}/><input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search documents by title or state…"/></label><button className="ovx-icon-button" onClick={load} disabled={loading} title="Refresh documents"><RefreshCw size={16}/></button></div>
        {loading ? <div className="ovx-empty"><Loader2 className="ovx-spin" size={22}/> Loading workspace records…</div> : filtered.length ? <div className="ovx-table-wrap"><table className="ovx-table"><thead><tr><th>DOCUMENT</th><th>STATUS</th><th>STATEMENTS</th><th>VERSION</th><th>LAST UPDATED</th><th/></tr></thead><tbody>{filtered.map(doc => <tr key={doc.document_id}><td><button className="ovx-doc-link" onClick={() => openDocument(doc.document_id)}><FileJson2 size={17}/><span><b>{doc.title}</b><small>{doc.document_id}</small></span></button></td><td><span className={`ovx-state state-${String(doc.state).toLowerCase()}`}>{humanState(doc.state)}</span></td><td>{doc.statement_count ?? 0}</td><td>v{doc.version}</td><td>{dateLabel(doc.updated_at)}</td><td><button className="ovx-row-open" onClick={() => openDocument(doc.document_id)} aria-label={`Open ${doc.title}`}><ArrowRight size={16}/></button></td></tr>)}</tbody></table></div> : <div className="ovx-empty"><FileJson2 size={27}/><b>{query ? "No matching documents" : "No OpenVEX documents yet"}</b><p>{query ? "Try another title or status." : "Create your first vulnerability statement document to establish a traceable disclosure record."}</p>{!query && workspaceRole !== "reviewer" && <button className="ovx-secondary" onClick={startNew}><Plus size={15}/> Create first document</button>}</div>}
      </section>
      <section className="ovx-guidance"><div className="ovx-guidance-icon"><ShieldCheck size={19}/></div><div><b>Keep statements grounded in evidence</b><p>Use <code>not_affected</code> only when a recognised justification or impact statement supports it. Missing reachability data is not proof that a product is unaffected.</p></div><span>PRIVATE BY DEFAULT</span></section>
    </>}
    {mode === "editor" && <section className="ovx-panel ovx-editor-panel"><div className="ovx-panel-head"><div><button className="ovx-back" onClick={() => setMode(selected ? "detail" : "overview")}><ArrowLeft size={15}/> Back</button><span className="ovx-kicker">{selected ? "DOCUMENT REVISION" : "NEW DISCLOSURE"}</span><h2>{selected ? "Edit OpenVEX draft" : "Create OpenVEX document"}</h2><p>Required information is validated by the API before a document is saved.</p></div><span className="ovx-standard">DRAFT ONLY</span></div>
      <form className="ovx-form" onSubmit={save}><div className="ovx-form-grid"><label>Document title<input required minLength={2} maxLength={160} value={draft.title} onChange={e => setDraft(old => ({ ...old, title: e.target.value }))} placeholder="e.g. Product security advisory — November 2026"/></label><label>Author role<input required minLength={2} maxLength={120} value={draft.role} onChange={e => setDraft(old => ({ ...old, role: e.target.value }))} placeholder="Security Engineering"/></label></div>
      {draft.statements.map((s, i) => <article className="ovx-statement-editor" key={i}><div className="ovx-statement-head"><div><span>STATEMENT {String(i + 1).padStart(2, "0")}</span><h3>Vulnerability and product</h3></div>{draft.statements.length > 1 && <button type="button" className="ovx-icon-button danger" onClick={() => setDraft(old => ({ ...old, statements: old.statements.filter((_, n) => n !== i) }))} aria-label="Remove statement"><Trash2 size={15}/></button>}</div>
        <div className="ovx-form-grid"><label>Vulnerability identifier / name<input required maxLength={240} value={s.vulnerability.name} onChange={e => updateVulnerability(i, "name", e.target.value)} placeholder="CVE-2026-XXXXX"/></label><label>Supplier (optional)<input maxLength={500} value={s.supplier} onChange={e => updateStatement(i, "supplier", e.target.value)} placeholder="Product supplier"/></label></div>
        <label>Vulnerability description<textarea rows={2} maxLength={4000} value={s.vulnerability.description} onChange={e => updateVulnerability(i, "description", e.target.value)} placeholder="Describe the vulnerability and its context."/></label>
        <label>Product Package URL or HTTP(S) IRI<input required value={s.products[0]?.["@id"] || ""} onChange={e => updateStatement(i, "products", [{ "@id": e.target.value }])} placeholder="pkg:npm/example-library@1.2.3"/><small>Use a package URL (pkg:) or a product identifier URI. Include the affected version where applicable.</small></label>
        <div className="ovx-form-grid"><label>Exploitability status<select value={s.status} onChange={e => updateStatement(i, "status", e.target.value)}>{STATUSES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>{s.status === "not_affected" && <label>Justification<select value={s.justification} onChange={e => updateStatement(i, "justification", e.target.value)}><option value="">Choose justification…</option>{JUSTIFICATIONS.map(([v,l]) => <option key={v} value={v}>{l}</option>)}</select></label>}</div>
        {s.status === "not_affected" && <label>Impact statement<textarea rows={2} maxLength={4000} value={s.impact_statement} onChange={e => updateStatement(i, "impact_statement", e.target.value)} placeholder="Explain the product impact and evidence supporting this conclusion."/><small>Provide this or a recognised justification. Do not infer non-impact from missing evidence.</small></label>}
        {s.status === "affected" && <label>Action statement <em>Required</em><textarea required rows={2} maxLength={4000} value={s.action_statement} onChange={e => updateStatement(i, "action_statement", e.target.value)} placeholder="Describe the mitigation, remediation, or action required."/></label>}
        <label>Status notes (optional)<textarea rows={2} maxLength={4000} value={s.status_notes} onChange={e => updateStatement(i, "status_notes", e.target.value)} placeholder="Additional context for this statement."/></label>
      </article>)}
      <button type="button" className="ovx-add-statement" onClick={() => setDraft(old => ({ ...old, statements: [...old.statements, blankStatement()] }))}><Plus size={15}/> Add another statement</button>
      <label>Revision note<input maxLength={500} value={draft.change_note} onChange={e => setDraft(old => ({ ...old, change_note: e.target.value }))} placeholder="What changed in this revision?"/></label>
      <div className="ovx-form-actions"><button type="button" className="ovx-secondary" onClick={() => setMode(selected ? "detail" : "overview")} disabled={busy}>Cancel</button><button type="submit" className="ovx-primary" disabled={busy}>{busy ? <Loader2 className="ovx-spin" size={16}/> : <CheckCircle2 size={16}/>} {busy ? "Saving…" : selected ? "Save new revision" : "Save OpenVEX draft"}</button></div></form>
    </section>}
    {mode === "detail" && selected && <section className="ovx-panel ovx-detail-panel"><div className="ovx-panel-head"><div><button className="ovx-back" onClick={() => { setMode("overview"); setSelected(null); }}><ArrowLeft size={15}/> All documents</button><span className="ovx-kicker">DOCUMENT / {selected.document_id?.slice(0, 8)}</span><h2>{selected.title}</h2><p>Version {selected.version} · Updated {dateLabel(selected.updated_at)}</p></div><span className={`ovx-state state-${String(selected.state).toLowerCase()}`}>{humanState(selected.state)}</span></div>
      <div className="ovx-detail-actions"><button className="ovx-secondary" onClick={validate} disabled={busy}><CheckCircle2 size={15}/> Validate</button>{workspaceRole !== "reviewer" && <button className="ovx-secondary" onClick={() => duplicate(selected.document_id)} disabled={busy}><Copy size={15}/> Duplicate</button>}<button className="ovx-primary" onClick={() => exportJson(selected.document_id)} disabled={busy}><ArrowDownToLine size={15}/> Export JSON</button>{workspaceRole !== "reviewer" && ["DRAFT", "REJECTED"].includes(selected.state) && <button className="ovx-secondary" onClick={startEdit} disabled={busy}>Edit draft</button>}</div>
      <section className="ovx-subpanel ovx-workflow-panel">
        <div className="ovx-subhead"><div><span className="ovx-kicker">DISCLOSURE LIFECYCLE</span><h3>Review & publication</h3><p>Approval is independent from submission. Only approved documents can be published.</p></div><ShieldCheck size={18}/></div>
        <div className="ovx-detail-actions">
          {workspaceRole === "owner" && <button className="ovx-secondary" onClick={inviteReviewer} disabled={busy}><Plus size={15}/> Invite reviewer</button>}
          {workspaceRole === "owner" && ["DRAFT", "REJECTED"].includes(selected.state) && <><button className="ovx-primary" onClick={() => runWorkflowAction("submit")} disabled={busy}><Clock3 size={15}/> Submit for review</button><button className="ovx-secondary" onClick={startEdit} disabled={busy}>Edit draft</button></>}
          {workspaceRole === "reviewer" && selected.state === "IN_REVIEW" && <><button className="ovx-primary" onClick={() => runWorkflowAction("approve")} disabled={busy}><CheckCircle2 size={15}/> Approve</button><button className="ovx-secondary" onClick={rejectForReview} disabled={busy}><X size={15}/> Reject</button></>}
          {workspaceRole === "owner" && selected.state === "APPROVED" && <button className="ovx-primary" onClick={() => runWorkflowAction("publish")} disabled={busy}><ShieldCheck size={15}/> Publish disclosure</button>}
          {workspaceRole === "owner" && selected.state === "PUBLISHED" && <button className="ovx-secondary" onClick={() => { if (window.confirm("Withdraw this public disclosure? The public JSON endpoint will stop serving it.")) runWorkflowAction("withdraw"); }} disabled={busy}><X size={15}/> Withdraw publication</button>}
        </div>
        {selected.state === "IN_REVIEW" && <p className="ovx-evidence-readonly">{workspaceRole === "reviewer" ? "Review the submitted revision and record an approval or rejection. The submitter cannot review their own submission." : "This document is awaiting an independent reviewer. Your workspace owner account cannot approve its own submission."}</p>}
        {workflow?.rejection_reason && <p className="ovx-evidence-readonly">Latest rejection reason: {workflow.rejection_reason}</p>}
        {publicPath && selected.state === "PUBLISHED" && <p className="ovx-evidence-readonly">Public OpenVEX JSON: <a href={publicPath} target="_blank" rel="noreferrer">{publicPath}</a></p>}
        <div className="ovx-timeline">{workflowEvents.map(event => <div className="ovx-revision" key={event.event_id}><span className="ovx-revision-dot"/><div><b>{humanState(event.event_type)}</b><small>{event.note || `${humanState(event.from_state)} → ${humanState(event.to_state)}`}</small><time>{dateLabel(event.created_at)}</time></div></div>)}</div>
      </section>
      <section className="ovx-subpanel ovx-evidence-panel">
        <div className="ovx-subhead"><div><span className="ovx-kicker">ARENA EVIDENCE GRAPH</span><h3>Evidence linked to statements</h3><p>Attach workspace-owned Security Command Center or Dependency Intelligence evidence. This never changes the vulnerability status automatically.</p></div><Link2 size={18}/></div>
        <div className="ovx-evidence-controls">
          <label>Statement<select value={evidenceStatementIndex} onChange={e => setEvidenceStatementIndex(e.target.value)}>{(selected.openvex?.statements || []).map((s, i) => <option key={i} value={i}>#{i + 1} · {s.vulnerability?.name || "Unnamed vulnerability"}</option>)}</select></label>
          <label>Evidence source<select value={evidenceSourceType} onChange={e => { const v=e.target.value; setEvidenceSourceType(v); const opts=v==="dependency_analysis"?(evidenceSources.dependency_analyses||[]):(evidenceSources.security_assessments||[]); setEvidenceSourceId(opts[0]?.source_id || opts[0]?.assessment_id || ""); }}>{<><option value="dependency_analysis">Dependency Intelligence</option><option value="security_assessment">Security Command Center</option></>}</select></label>
          <label className="ovx-evidence-wide">Analysis / assessment<select value={evidenceSourceId} onChange={e => setEvidenceSourceId(e.target.value)}><option value="">Choose source…</option>{sourceOptions.map(x => <option key={x.id} value={x.id}>{x.label}</option>)}</select></label>
          {evidenceSourceType === "dependency_analysis" && <label>Advisory index (0-based)<input type="number" min="0" max="499" value={advisoryIndex} onChange={e => setAdvisoryIndex(e.target.value)}/><small>Choose the advisory position from the saved analysis report.</small></label>}
          <label className="ovx-evidence-wide">Internal evidence note (optional)<input maxLength={1000} value={evidenceNote} onChange={e => setEvidenceNote(e.target.value)} placeholder="Why this evidence is relevant to this statement"/></label>
        </div>
        {!["DRAFT", "REJECTED"].includes(selected.state) && <p className="ovx-evidence-readonly">Evidence links can only be changed while this document is a draft or rejected.</p>}
        <div className="ovx-evidence-actions">{workspaceRole === "owner" && <button className="ovx-primary" onClick={attachEvidence} disabled={busy || !evidenceSourceId || !["DRAFT", "REJECTED"].includes(selected.state)}><Link2 size={15}/> Link evidence to statement</button>}<span>{evidenceLinks.length} linked evidence record(s)</span></div>
        {evidenceLinks.length > 0 ? <div className="ovx-evidence-list">{evidenceLinks.map(item => <article key={item.evidence_id}><div><b>Statement #{Number(item.statement_index) + 1} · {item.evidence?.source || item.source_type}</b><small>{item.evidence?.filename || item.source_id} · {dateLabel(item.created_at)}</small></div><p>{item.evidence?.advisory ? `${item.evidence.advisory.id || "Advisory"} · ${item.evidence.advisory.package || ""}@${item.evidence.advisory.version || ""} · ${item.evidence.advisory.reachability || "UNKNOWN"}` : `Assessment ${item.evidence?.assessment_id || item.source_id} · ${item.evidence?.result_status || item.evidence?.pipeline_status || "Evidence linked"}`}</p>{item.orphaned && <small>Statement changed since this evidence was linked; review the association.</small>}</article>)}</div> : <div className="ovx-evidence-empty"><Database size={17}/> No evidence linked yet. Choose a source and attach it to a statement.</div>}
      </section>
      {validation && <div className={`ovx-validation ${validation.valid ? "valid" : "invalid"}`}><div>{validation.valid ? <CheckCircle2 size={18}/> : <X size={18}/>}<b>{validation.valid ? "OpenVEX validation passed" : "Validation needs attention"}</b><span>{validation.specification}</span></div>{validation.errors?.map((e,i)=><p key={i}>{e}</p>)}</div>}
      <div className="ovx-detail-grid"><article className="ovx-subpanel"><div className="ovx-subhead"><div><span className="ovx-kicker">STANDARD DOCUMENT</span><h3>Statement preview</h3></div><FileJson2 size={18}/></div><div className="ovx-json-preview"><pre>{JSON.stringify(selected.openvex, null, 2)}</pre></div></article><aside className="ovx-subpanel"><div className="ovx-subhead"><div><span className="ovx-kicker">AUDIT TRAIL</span><h3>Revision history</h3></div><History size={18}/></div><div className="ovx-timeline">{revisions.map(r=><div className="ovx-revision" key={r.revision_id || r.version}><span className="ovx-revision-dot"/><div><b>Version {r.version}</b><small>{r.change_note || "Revision saved"}</small><small>{r.changed_by || "Workspace member"}</small><time>{dateLabel(r.created_at)}</time></div></div>)}</div></aside></div>
      <div className="ovx-guidance"><div className="ovx-guidance-icon"><Clock3 size={18}/></div><div><b>{selected.state === "PUBLISHED" ? "Public disclosure is live" : "Private until approved and published"}</b><p>Internal evidence, reviewer notes and workspace metadata are never included in the public OpenVEX JSON endpoint. Publication requires independent approval and workspace-owner permission.</p></div><span>{selected.state === "PUBLISHED" ? "PUBLISHED" : "PRIVATE"}</span></div>
    </section>}
    <footer className="ovx-footer"><span>ARENA / OPENVEX MANAGEMENT</span><span>Open standard <i/> Workspace scoped <i/> Versioned disclosures</span></footer>
  </main>;
}
