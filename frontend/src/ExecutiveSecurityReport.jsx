import { API_BASE_URL } from "./config/api.js";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle, CheckCircle2, ChevronDown, ChevronRight,
  FileText, Loader2, Printer, RefreshCw, ShieldCheck
} from "lucide-react";
import "./ExecutiveSecurityReport.css";

const API_URL = API_BASE_URL;

async function reportFetch(path, options = {}) {
  const token = sessionStorage.getItem("arena.auth.token");
  const headers = { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(options.body ? { "Content-Type": "application/json" } : {}) };
  const response = await fetch(`${API_URL}${path}`, {
    credentials: "include",
    ...options,
    headers: { ...headers, ...(options.headers || {}) },
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(payload.detail || `Request failed (${response.status}).`);
  }
  return payload;
}

function dateLabel(value) {
  if (!value) return "Not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

function safeText(value, fallback = "Not provided") {
  if (value === null || value === undefined || value === "") return fallback;
  if (typeof value === "string" || typeof value === "number") return String(value);
  return fallback;
}

function FindingsTable({ findings }) {
  if (!findings?.length) {
    return <div className="esr-empty"><CheckCircle2 size={17} /> No severity-rated findings were extracted from this linked report. This is not a security clearance.</div>;
  }
  return (
    <div className="esr-findings">
      {findings.map((finding, index) => (
        <article className="esr-finding" key={`${finding.title}-${finding.file || ""}-${index}`}>
          <div className="esr-finding-top">
            <span className={`esr-severity esr-${String(finding.severity || "info").toLowerCase()}`}>{finding.severity || "REVIEW"}</span>
            <strong>{finding.title || "Untitled finding"}</strong>
          </div>
          <div className="esr-finding-meta">
            <span>{safeText(finding.category, "General")}</span>
            {finding.file && <code>{finding.file}{finding.line ? `:${finding.line}` : ""}</code>}
          </div>
          {finding.impact && <p>{finding.impact}</p>}
          {finding.recommendation && <div className="esr-recommendation"><strong>Recommended action</strong><span>{finding.recommendation}</span></div>}
          <small>Validation: {safeText(finding.status, "Requires validation")}</small>
        </article>
      ))}
    </div>
  );
}

function SourcePanel({ title, status, record, report, type }) {
  const [expanded, setExpanded] = useState(true);
  const isReady = status === "COMPLETED";
  const isLinked = status === "NOT_LINKED_TO_PROJECT";
  const isNotRun = status === "NOT_RUN";
  const reportSummary = report?.summary || report?.executive_summary || report?.overview;
  const findings = Array.isArray(report?.findings) ? report.findings : [];
  return (
    <section className="esr-source-panel">
      <button className="esr-source-heading" onClick={() => setExpanded(v => !v)} type="button">
        <span className={`esr-source-icon ${isReady ? "ready" : "missing"}`}>
          {isReady ? <ShieldCheck size={18} /> : <AlertTriangle size={18} />}
        </span>
        <span className="esr-source-title"><strong>{title}</strong><small>{isReady ? `Completed · ${dateLabel(record?.assessment?.completed_at || record?.updated_at || record?.created_at)}` : "Not assessed for this linked project identity"}</small></span>
        <span className={`esr-source-status ${isReady ? "complete" : "not-assessed"}`}>{isReady ? "COMPLETED" : isLinked ? "NOT LINKED" : isNotRun ? "NOT RUN" : "NOT ASSESSED"}</span>
        {expanded ? <ChevronDown size={17} /> : <ChevronRight size={17} />}
      </button>
      {expanded && isReady && (
        <div className="esr-source-content">
          <div className="esr-source-summary">
            <span>Saved assessment ID</span>
            <code>{record?.assessment?.assessment_id || record?.assessment_id || record?.analysis_id || "—"}</code>
          </div>
          {reportSummary && <p className="esr-source-description">{typeof reportSummary === "string" ? reportSummary : JSON.stringify(reportSummary)}</p>}
          {type === "security" && (
            <div className="esr-stage-list">
              {Object.entries(report?.stages || {}).map(([stage, value]) => (
                <div key={stage}><span>{stage.replaceAll("_", " ")}</span><b>{safeText(value?.status, "RECORDED")}</b></div>
              ))}
            </div>
          )}
          {type === "readiness" && <FindingsTable findings={findings} />}
          {type === "dependency" && <FindingsTable findings={findings} />}
          {type === "engineering" && (
            <div className="esr-stage-list">
              <div><span>Tool</span><b>{safeText(record?.run_type, "Engineering Intelligence")}</b></div>
              {report?.summary?.risk && <div><span>Risk estimate</span><b>{safeText(report.summary.risk)}</b></div>}
              {report?.summary?.files_changed !== undefined && <div><span>Changed files / affected modules</span><b>{report.summary.files_changed} / {report.summary.affected_modules ?? "—"}</b></div>}
              {report?.summary?.drift_items !== undefined && <div><span>Runtime drift items</span><b>{report.summary.drift_items}</b></div>}
              {report?.summary?.events !== undefined && <div><span>Events / critical / high</span><b>{report.summary.events} / {report.summary.critical} / {report.summary.high}</b></div>}
              {report?.confidence && <div><span>Analysis confidence</span><b>{report.confidence}</b></div>}
              {report?.patterns?.length > 0 && <div><span>Pattern hypotheses</span><b>{report.patterns.map(item => item.pattern).join(" · ")}</b></div>}
            </div>
          )}
          <details className="esr-raw-details">
            <summary>View complete saved source report data</summary>
            <pre>{JSON.stringify(report, null, 2)}</pre>
          </details>
        </div>
      )}
      {expanded && !isReady && <p className="esr-not-assessed-note">{isLinked ? "This product currently stores reports without a verified link to this project snapshot. ARENA will not infer an association." : isNotRun ? "No run of this Engineering Intelligence tool has been saved for the selected project assessment." : "This source has no completed assessment linked by the exact project identity. ARENA will not infer a pass or import another project's report."}</p>}
    </section>
  );
}

export default function ExecutiveSecurityReport() {
  const [available, setAvailable] = useState([]);
  const [selectedId, setSelectedId] = useState("");
  const [report, setReport] = useState(null);
  const [loadingList, setLoadingList] = useState(true);
  const [loadingReport, setLoadingReport] = useState(false);
  const [error, setError] = useState("");
  const [dependencyAnalyses, setDependencyAnalyses] = useState([]);
  const [selectedDependencyId, setSelectedDependencyId] = useState("");
  const [linkingDependency, setLinkingDependency] = useState(false);
  const [dependencyMessage, setDependencyMessage] = useState("");

  const loadAvailable = useCallback(async (preferredId = "") => {
    setLoadingList(true);
    setError("");
    try {
      const payload = await reportFetch("/arena/executive-report/available");
      const items = Array.isArray(payload.reports) ? payload.reports : [];
      setAvailable(items);
      const nextId = preferredId || (items.some(item => item.assessment_ids?.includes(selectedId)) ? selectedId : items[0]?.assessment_ids?.[0] || "");
      setSelectedId(nextId);
      if (!nextId) setReport(null);
      return nextId;
    } catch (err) {
      setError(err.message || "Could not load completed assessments.");
      return "";
    } finally {
      setLoadingList(false);
    }
  }, [selectedId]);

  const loadReport = useCallback(async (assessmentId) => {
    if (!assessmentId) return;
    setLoadingReport(true);
    setError("");
    try {
      const payload = await reportFetch(`/arena/executive-report/${encodeURIComponent(assessmentId)}`);
      setReport(payload);
    } catch (err) {
      setReport(null);
      setError(err.message || "Could not generate the executive report.");
    } finally {
      setLoadingReport(false);
    }
  }, []);

  const loadDependencyAnalyses = useCallback(async () => {
    try {
      const payload = await reportFetch("/arena/dependency-intelligence/analyses?limit=100");
      const items = Array.isArray(payload.analyses) ? payload.analyses : [];
      setDependencyAnalyses(items);
      setSelectedDependencyId(current => current && items.some(item => item.analysis_id === current) ? current : items[0]?.analysis_id || "");
    } catch (err) {
      setDependencyMessage(err.message || "Could not load Dependency Intelligence reports.");
    }
  }, []);

  const linkDependencyAnalysis = useCallback(async () => {
    if (!selectedId || !selectedDependencyId) return;
    setLinkingDependency(true);
    setDependencyMessage("");
    try {
      await reportFetch(`/arena/dependency-intelligence/analyses/${encodeURIComponent(selectedDependencyId)}/link`, {
        method: "POST",
        body: JSON.stringify({ assessment_id: selectedId }),
      });
      setDependencyMessage("Dependency report linked to this exact project identity.");
      await loadDependencyAnalyses();
      await loadReport(selectedId);
    } catch (err) {
      setDependencyMessage(err.message || "Could not link the dependency report.");
    } finally {
      setLinkingDependency(false);
    }
  }, [selectedId, selectedDependencyId, loadDependencyAnalyses, loadReport]);

  useEffect(() => {
    loadAvailable();
  }, []);

  useEffect(() => {
    loadDependencyAnalyses();
  }, [loadDependencyAnalyses]);

  useEffect(() => {
    if (selectedId) loadReport(selectedId);
  }, [selectedId, loadReport]);

  const selectedProject = useMemo(
    () => available.find(item => item.assessment_ids?.includes(selectedId)),
    [available, selectedId]
  );
  const summary = report?.summary;
  const severity = summary?.severity_counts || {};

  return (
    <div className="executive-report-page">
      <header className="esr-hero">
        <div className="esr-hero-mark"><FileText size={25} /></div>
        <div className="esr-hero-copy">
          <div className="esr-eyebrow">ARENA · CUSTOMER REPORTING</div>
          <h1>Executive Security Report</h1>
          <p>A decision-ready summary of project-linked security, production, dependency, release and engineering intelligence evidence.</p>
        </div>
        <div className="esr-hero-side"><span>WORKSPACE SCOPED</span><ShieldCheck size={23} /></div>
      </header>

      <div className="esr-toolbar">
        <div className="esr-project-select">
          <label htmlFor="esr-project">ASSESSED PROJECT</label>
          <select id="esr-project" value={selectedId} onChange={event => setSelectedId(event.target.value)} disabled={loadingList || !available.length}>
            {available.length === 0 && <option value="">No completed assessments yet</option>}
            {available.map(item => item.assessment_ids.map(id => (
              <option key={id} value={id}>{item.filename} · {id.slice(0, 8)}</option>
            )))}
          </select>
          {selectedProject && <small>Project identity: {selectedProject.project_id}</small>}
        </div>
        <div className="executive-report-actions">
          <button type="button" className="esr-secondary-button" onClick={() => loadAvailable(selectedId)} disabled={loadingList}><RefreshCw size={15} /> Refresh</button>
          <button type="button" className="esr-primary-button" onClick={() => window.print()} disabled={!report || loadingReport}><Printer size={16} /> Export professional PDF</button>
        </div>
      </div>

      {selectedId && (
        <section className="esr-link-dependency no-print">
          <div className="esr-link-dependency-copy">
            <strong>Include a Dependency Intelligence report</strong>
            <p>Choose a saved dependency analysis and explicitly link it to the selected completed project assessment. GitHub links use the pinned repository, branch and commit; ZIP links use the persisted project ID.</p>
          </div>
          <div className="esr-link-dependency-controls">
            <select value={selectedDependencyId} onChange={event => setSelectedDependencyId(event.target.value)} disabled={!dependencyAnalyses.length || linkingDependency}>
              {!dependencyAnalyses.length && <option value="">No saved dependency analyses</option>}
              {dependencyAnalyses.map(item => (
                <option key={item.analysis_id} value={item.analysis_id}>
                  {item.filename} · {String(item.analysis_id).slice(0, 8)}{item.arena_project_link ? " · currently linked" : " · unlinked"}
                </option>
              ))}
            </select>
            <button type="button" className="esr-secondary-button" onClick={linkDependencyAnalysis} disabled={!selectedDependencyId || !selectedId || linkingDependency}>
              {linkingDependency ? <Loader2 size={15} className="esr-spin" /> : <CheckCircle2 size={15} />} Link to selected project
            </button>
          </div>
          {dependencyMessage && <small className="esr-link-dependency-message">{dependencyMessage}</small>}
        </section>
      )}

      {error && <div className="esr-error"><AlertTriangle size={17} /> {error}</div>}
      {(loadingList || loadingReport) && <div className="esr-loading"><Loader2 size={20} className="esr-spin" /> {loadingList ? "Loading completed project assessments…" : "Preparing the executive report…"}</div>}

      {!loadingList && available.length === 0 && !error && (
        <div className="esr-empty-state"><div><FileText size={28} /></div><h2>Your first executive report is one completed assessment away.</h2><p>Complete a Security Command assessment or Production Readiness review. The report action will become available automatically.</p></div>
      )}

      {report && !loadingReport && (
        <article className="esr-report-document">
          <div className="esr-document-topline"><span>CONFIDENTIAL · WORKSPACE REPORT</span><span>GENERATED {dateLabel(report.generated_at)}</span></div>
          <div className="esr-document-title">
            <div><div className="esr-document-kicker">EXECUTIVE SECURITY ASSESSMENT</div><h2>{safeText(report.project?.filename, "Assessed project")}</h2><p>Project ID: {safeText(report.project?.project_id)}</p>{report.source_metadata?.type === "github" && <p>GitHub: {report.source_metadata.repository} · {report.source_metadata.branch} · commit {String(report.source_metadata.commit_sha || "").slice(0, 12)} (pinned)</p>}</div>
            <div className="esr-document-brand"><ShieldCheck size={28} /><strong>ARENA</strong><small>SECURITY INTELLIGENCE</small></div>
          </div>

          <section className="esr-posture">
            <div><span>OVERALL EVIDENCE POSTURE</span><h3>{summary?.posture || "Evidence unavailable"}</h3><p>{summary?.posture_detail || "The linked source reports did not provide an executive summary."}</p></div>
            <div className="esr-posture-count"><strong>{summary?.finding_count ?? 0}</strong><span>SEVERITY-RATED FINDINGS</span></div>
          </section>

          <section className="esr-metrics">
            {["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map(level => (
              <div className={`esr-metric metric-${level.toLowerCase()}`} key={level}><strong>{severity[level] || 0}</strong><span>{level}</span></div>
            ))}
          </section>

          <section className="esr-report-section">
            <div className="esr-section-heading"><span>01</span><div><h3>Assessment coverage</h3><p>Only completed reports linked to this exact project identity are included.</p></div></div>
            <div className="esr-coverage-grid">
              {Object.entries(report.source_availability || {}).map(([key, value]) => (
                <div className="esr-coverage-item" key={key}>
                  {value === "COMPLETED" ? <CheckCircle2 size={17} /> : <AlertTriangle size={17} />}
                  <div><strong>{key.replaceAll("_", " ")}</strong><small>{value === "COMPLETED" ? "Completed evidence included" : value === "NOT_ASSESSED" ? "Not assessed" : value === "NOT_RUN" ? "No run recorded for this project" : "Not linked to this project"}</small></div>
                </div>
              ))}
            </div>
          </section>

          <section className="esr-report-section">
            <div className="esr-section-heading"><span>02</span><div><h3>Executive findings</h3><p>Severity-rated findings extracted from the linked source reports.</p></div></div>
            <FindingsTable findings={summary?.findings || []} />
          </section>

          <section className="esr-report-section">
            <div className="esr-section-heading"><span>03</span><div><h3>Prioritized recommendations</h3><p>Actions recorded in the underlying assessment evidence.</p></div></div>
            {summary?.recommendations?.length ? <ol className="esr-recommendations">{summary.recommendations.map((item, index) => <li key={`${index}-${item}`}>{item}</li>)}</ol> : <p className="esr-not-assessed-note">No explicit recommendations were extracted. Review the source reports and validate required actions.</p>}
          </section>

          <section className="esr-report-section">
            <div className="esr-section-heading"><span>04</span><div><h3>Underlying assessment reports</h3><p>Saved assessment evidence and source status.</p></div></div>
            {(report.sources?.security_command || []).length
              ? report.sources.security_command.map((record, index) => <SourcePanel key={record.assessment?.assessment_id || index} title={`Security Command · Assessment ${index + 1}`} status="COMPLETED" record={record} report={record.arena} type="security" />)
              : <SourcePanel title="Security Command" status="NOT_ASSESSED" />}
            {(report.sources?.production_readiness || []).length
              ? report.sources.production_readiness.map((record, index) => <SourcePanel key={record.assessment_id || index} title={`Production Readiness · Assessment ${index + 1}`} status="COMPLETED" record={record} report={record.report} type="readiness" />)
              : <SourcePanel title="Production Readiness" status="NOT_ASSESSED" />}
            {(report.sources?.dependency_intelligence || []).length
              ? report.sources.dependency_intelligence.map((record, index) => <SourcePanel key={record.analysis_id || index} title={`Dependency Intelligence · Report ${index + 1}`} status="COMPLETED" record={record} report={record.report} type="dependency" />)
              : <SourcePanel title="Dependency Intelligence" status={report.source_availability?.dependency_intelligence} />}
             {["CHANGEVERSE", "RUNTIME_SHADOW", "INCIDENT_REPLAY"].map((runType) => {
               const records = (report.sources?.engineering_intelligence || []).filter(item => item.run_type === runType);
               const key = runType.toLowerCase();
               const title = runType.replaceAll("_", " ");
               return records.length
                 ? records.map((record, index) => <SourcePanel key={record.run_id || index} title={`${title} · Run ${index + 1}`} status="COMPLETED" record={record} report={record.report} type="engineering" />)
                 : <SourcePanel key={runType} title={title} status={report.source_availability?.[key] || "NOT_RUN"} />;
             })}
            {(report.sources?.release_intelligence || []).length
              ? report.sources.release_intelligence.map((record, index) => <SourcePanel key={record.record_id || index} title={`Release Intelligence · ${record.record_type || "Report"} ${index + 1}`} status="COMPLETED" record={record} report={record.report} type="release" />)
              : <SourcePanel title="Release Intelligence" status={report.source_availability?.release_intelligence} />}
          </section>

          <section className="esr-report-section esr-limitations">
            <div className="esr-section-heading"><span>05</span><div><h3>Scope and limitations</h3><p>Interpret this report in the context of the evidence actually collected.</p></div></div>
            <ul>{(report.limitations || []).map((item, index) => <li key={index}>{item}</li>)}</ul>
          </section>

          <footer className="esr-document-footer"><span>ARENA · Executive Security Report</span><span>Evidence-led · Not a certification</span></footer>
        </article>
      )}
    </div>
  );
}
