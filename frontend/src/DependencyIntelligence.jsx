import { API_BASE_URL } from "./config/api.js";
import { useEffect, useMemo, useState } from "react";
import {
  Activity, AlertTriangle, ArrowRight, Boxes, CheckCircle2, ChevronDown,
  CircleHelp, CloudUpload, Code2, Download, FileCode2, GitBranch,
  LoaderCircle, LockKeyhole, Network, Package, Radar, RefreshCw, Search,
  ShieldAlert, ShieldCheck,
} from "lucide-react";
import "./DependencyIntelligence.css";
import "./DependencyIntelligenceProjects.css";

const API_URL = API_BASE_URL;

function Metric({ label, value, tone, icon: Icon }) {
  return <div className={`di-metric ${tone || ""}`}><span className="di-metric-icon"><Icon size={17}/></span><strong>{value}</strong><small>{label}</small></div>;
}

function StatePill({ state }) {
  const value = String(state || "UNKNOWN").toUpperCase();
  return <span className={`di-state di-state-${value.toLowerCase()}`}>{value.replaceAll("_", " ")}</span>;
}

export default function DependencyIntelligence() {
  const [file, setFile] = useState(null);
  const [report, setReport] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [enrich, setEnrich] = useState(true);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(null);
  const [dragging, setDragging] = useState(false);
  const [projects, setProjects] = useState([]);
  const [projectsLoading, setProjectsLoading] = useState(true);
  const [selectedAssessment, setSelectedAssessment] = useState(() => {
    try { return localStorage.getItem("arena.dependency.selected.assessment") || ""; } catch { return ""; }
  });
  const [projectsError, setProjectsError] = useState("");
  const [projectRefresh, setProjectRefresh] = useState(0);

  useEffect(() => {
    try { if (selectedAssessment) localStorage.setItem("arena.dependency.selected.assessment", selectedAssessment); } catch { /* Selection remains active for this session. */ }
  }, [selectedAssessment]);

  const selectedProject = useMemo(
    () => projects.find((project) => project.assessment_id === selectedAssessment) || null,
    [projects, selectedAssessment]
  );

  useEffect(() => {
    const controller = new AbortController();
    const loadProjects = async () => {
      setProjectsLoading(true);
      setProjectsError("");
      try {
        const token = sessionStorage.getItem("arena.auth.token");
        if (!token) throw new Error("Your ARENA session has expired. Sign in again to load project snapshots.");
        const response = await fetch(`${API_URL}/arena/dependency-intelligence/projects`, {
          headers: { Authorization: `Bearer ${token}` },
          signal: controller.signal,
        });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(payload.detail || `Could not load projects (${response.status}).`);
        const available = Array.isArray(payload.projects) ? payload.projects : [];
        setProjects(available);
        setSelectedAssessment((current) => current && available.some((item) => item.assessment_id === current)
          ? current : (available.find((item) => item.source_available)?.assessment_id || available[0]?.assessment_id || ""));
      } catch (err) {
        if (err.name !== "AbortError") setProjectsError(err.message || "Could not load project snapshots.");
      } finally {
        if (!controller.signal.aborted) setProjectsLoading(false);
      }
    };
    loadProjects();
    return () => controller.abort();
  }, [projectRefresh]);

  const advisories = Array.isArray(report?.advisories) ? report.advisories : [];
  const callGraph = report?.call_graph || {};
  const graphEntryPoints = Array.isArray(callGraph.entry_points) ? callGraph.entry_points : [];
  const graphParseErrors = Array.isArray(callGraph.parse_errors) ? callGraph.parse_errors : [];
  const graphImports = callGraph.imports_by_package && typeof callGraph.imports_by_package === "object" ? callGraph.imports_by_package : {};
  const limitations = Array.isArray(report?.limitations) ? report.limitations : [];
  // Derive every classification metric from the exact advisory array rendered below.
  // This prevents stale or differently-normalized API summary fields from disagreeing.
  const classificationCounts = useMemo(() => advisories.reduce((counts, item) => {
    const state = String(item.reachability || "UNKNOWN").toUpperCase();
    if (state === "REACHABLE") counts.reachable += 1;
    else if (state === "REVIEW_REQUIRED") counts.review_required += 1;
    else counts.unknown += 1;
    return counts;
  }, { reachable: 0, review_required: 0, unknown: 0 }), [advisories]);
  const normalizedExport = useMemo(() => report ? ({
    ...report,
    summary: {
      ...(report.summary || {}),
      dependencies: report.summary?.dependencies ?? report.dependencies?.length ?? 0,
      advisories: advisories.length,
      reachable: classificationCounts.reachable,
      review_required: classificationCounts.review_required,
      unknown: classificationCounts.unknown,
      dormant: 0,
    },
  }) : null, [report, advisories, classificationCounts]);
  const filtered = useMemo(() => advisories.filter((item) =>
    `${item.id} ${item.package} ${item.summary}`.toLowerCase().includes(query.toLowerCase())
  ), [advisories, query]);

  const selectZipFile = (candidate) => {
    if (!candidate) return;
    if (!candidate.name?.toLowerCase().endsWith(".zip")) {
      setFile(null);
      setReport(null);
      setError("Choose a .zip archive. Other file types are not supported.");
      return;
    }
    if (candidate.size > 25 * 1024 * 1024) {
      setFile(null);
      setReport(null);
      setError("This ZIP exceeds the 25 MB Dependency Intelligence upload limit.");
      return;
    }
    setFile(candidate);
    setReport(null);
    setError("");
  };

  const analyze = async () => {
    if (!file || busy) return;
    setBusy(true); setError(""); setReport(null); setSelected(null);
    try {
      const token = sessionStorage.getItem("arena.auth.token");
      if (!token) throw new Error("Your ARENA session has expired. Sign in again to run dependency analysis.");
      const body = new FormData(); body.append("file", file);
      const response = await fetch(`${API_URL}/arena/dependency-intelligence/analyze?enrich_osv=${enrich}`, {
        method: "POST", headers: { Authorization: `Bearer ${token}` }, body,
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.detail || `Analysis failed (${response.status}).`);
      setReport(payload);
    } catch (err) { setError(err.message || "Dependency analysis could not be completed."); }
    finally { setBusy(false); }
  };

  const analyzeSelectedProject = async () => {
    if (!selectedAssessment || busy) return;
    setBusy(true); setError(""); setReport(null); setSelected(null);
    try {
      const token = sessionStorage.getItem("arena.auth.token");
      if (!token) throw new Error("Your ARENA session has expired. Sign in again to run dependency analysis.");
      const response = await fetch(`${API_URL}/arena/dependency-intelligence/analyze-project?enrich_osv=${enrich}`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ assessment_id: selectedAssessment }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.detail || `Analysis failed (${response.status}).`);
      setReport(payload);
    } catch (err) { setError(err.message || "Dependency analysis could not be completed."); }
    finally { setBusy(false); }
  };

  const downloadJSON = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(normalizedExport, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob); const anchor = document.createElement("a");
    anchor.href = url; anchor.download = "arena-dependency-intelligence.json"; anchor.click(); URL.revokeObjectURL(url);
  };

  return <div className="dependency-intel">
    <section className="di-hero">
      <div className="di-hero-grid" aria-hidden="true"/>
      <div className="di-hero-copy">
        <div className="di-eyebrow"><span/> RELEASE ENGINEERING / DEPENDENCY INTELLIGENCE</div>
        <h2>Know what your code <em>actually reaches.</em></h2>
        <p>Connect dependency advisories to application source evidence. Separate package presence from demonstrated execution paths—without executing untrusted code.</p>
        <div className="di-hero-tags"><span><ShieldCheck size={13}/> Evidence-led</span><span><Network size={13}/> Static call graph</span><span><LockKeyhole size={13}/> Source stays unexecuted</span></div>
      </div>
      <div className="di-hero-visual" aria-hidden="true">
        <div className="di-orbit di-orbit-a"/><div className="di-orbit di-orbit-b"/><div className="di-orbit di-orbit-c"/>
        <div className="di-orbit-core"><Network size={29}/></div>
        <span className="di-node di-node-a"><Code2 size={15}/></span><span className="di-node di-node-b"><Package size={15}/></span><span className="di-node di-node-c"><ShieldAlert size={15}/></span>
        <div className="di-visual-label">CALL PATH ANALYSIS<small>STATIC · EXPLAINABLE</small></div>
      </div>
    </section>

    <section className="di-project-card">
      <div className="di-project-card-head">
        <div><span className="di-kicker">01 / CONNECTED PROJECTS</span><h3>Continue with an existing project</h3><p>Analyze a completed ZIP or GitHub snapshot already stored in your workspace. No second upload required.</p></div>
        <span className="di-project-count"><GitBranch size={13}/>{projects.filter((project) => project.source_available).length} AVAILABLE</span>
      </div>
      {projectsLoading ? <div className="di-project-loading"><LoaderCircle className="di-spin" size={18}/> Loading your completed project snapshots…</div> : projects.length ? (
        <div className="di-project-picker">
          <label className="di-project-select-wrap"><span>PROJECT SNAPSHOT</span><select value={selectedAssessment} onChange={(event) => { setSelectedAssessment(event.target.value); setReport(null); setError(""); }}><option value="">Choose a completed project</option>{projects.map((project) => <option key={project.assessment_id} value={project.assessment_id} disabled={!project.source_available}>{project.filename} · {project.source?.type === "github" ? `${project.source.repository} / ${project.source.branch}` : "ZIP upload"} · {project.examination}{project.source_available ? "" : " · SOURCE UNAVAILABLE"}</option>)}</select></label>
          <div className="di-project-meta">{selectedProject ? <><span className={`di-source-icon ${selectedProject.source?.type === "github" ? "is-github" : ""}`}>{selectedProject.source?.type === "github" ? <GitBranch size={16}/> : <FileCode2 size={16}/>}</span><div><strong>{selectedProject.source?.type === "github" ? selectedProject.source.repository : selectedProject.filename}</strong><small>{selectedProject.source?.type === "github" ? `${selectedProject.source.branch} · ${String(selectedProject.source.commit_sha || "").slice(0, 10)}` : "Stored ZIP snapshot"} · {selectedProject.examination}</small></div><span className={`di-project-ready ${selectedProject.source_available ? "" : "is-missing"}`}>{selectedProject.source_available ? <><CheckCircle2 size={13}/> READY</> : <><AlertTriangle size={13}/> SOURCE MISSING</>}</span></> : <span className="di-project-placeholder">Select a snapshot to view its source details.</span>}</div>
          <button className="di-run-button di-project-run" disabled={!selectedAssessment || !selectedProject?.source_available || busy} onClick={analyzeSelectedProject}>{busy ? <><LoaderCircle className="di-spin" size={16}/> Analyzing snapshot</> : <>Analyze selected project <ArrowRight size={16}/></>}</button>
        </div>
      ) : <div className="di-project-empty"><span><Boxes size={20}/></span><div><strong>No completed project snapshots yet</strong><p>Run a Security Command or Production Readiness examination using ZIP or GitHub first. You can also upload a ZIP directly below.</p></div></div>}
      {projectsError && <div className="di-project-warning"><AlertTriangle size={15}/><span>{projectsError}</span><button onClick={() => setProjectRefresh((value) => value + 1)}><RefreshCw size={12}/> Retry</button></div>}
      <div className="di-source-divider"><span/>OR USE A NEW ZIP SNAPSHOT<span/></div>
    </section>

    <section className="di-upload-card">
      <div className="di-upload-head"><div><span className="di-kicker">02 / ALTERNATIVE SOURCE INPUT</span><h3>Analyze a new ZIP snapshot</h3><p>Upload only when you don't already have a connected project snapshot. Maximum 25 MB.</p></div><span className="di-step-index">ZIP UPLOAD</span></div>
      <label className={`di-dropzone ${dragging ? "is-dragging" : ""} ${file ? "has-file" : ""}`} onDragOver={(event) => { event.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={(event) => { event.preventDefault(); setDragging(false); selectZipFile(event.dataTransfer.files?.[0]); }}>
        <input type="file" accept=".zip,application/zip" onChange={(event) => { selectZipFile(event.target.files?.[0]); event.target.value = ""; }}/>
        <span className="di-upload-icon"><CloudUpload size={24}/></span>
        <span className="di-upload-main">{file ? file.name : "Drop your project archive here"}</span>
        <span className="di-upload-sub">{file ? `${(file.size / 1024 / 1024).toFixed(2)} MB · Ready for analysis` : "or browse files · ZIP archive"}</span>
      </label>
      <div className="di-upload-controls">
        <label className="di-toggle"><input type="checkbox" checked={enrich} onChange={(event) => setEnrich(event.target.checked)}/><span className="di-toggle-track"/><span>Enrich dependencies with OSV advisories<small>Requires outbound access to api.osv.dev; analysis still runs if unavailable.</small></span></label>
        <button className="di-run-button" disabled={!file || busy} onClick={analyze}>{busy ? <><LoaderCircle className="di-spin" size={17}/> Analyzing codebase</> : <>Run reachability analysis <ArrowRight size={17}/></>}</button>
      </div>
      {error && <div className="di-error"><AlertTriangle size={16}/>{error}</div>}
    </section>

    {busy && <div className="di-progress"><div className="di-progress-orb"><Radar size={22}/></div><div><strong>Building dependency intelligence</strong><p>Reading dependency manifests, analyzing supported Python, JavaScript/TypeScript and Java source, and checking advisory metadata. Uploaded code is not executed.</p></div><LoaderCircle className="di-spin" size={19}/></div>}

    {report && <div className="di-results">
      <section className="di-result-heading"><div><span className="di-kicker">03 / ANALYSIS OUTPUT</span><h3>{report.filename}</h3><p>{report.arena_project_link?.source_metadata?.type === "github" ? `GitHub · ${report.arena_project_link.source_metadata.repository} · ${report.arena_project_link.source_metadata.branch} · ${String(report.arena_project_link.source_metadata.commit_sha || "").slice(0, 10)}` : report.arena_project_link ? "Existing workspace project snapshot" : "New ZIP upload"} · {report.osv_status} · Saved analysis {report.analysis_id ? report.analysis_id.slice(0, 8) : "not persisted"}</p></div><button className="di-export-button" onClick={downloadJSON}><Download size={15}/> Export analysis JSON</button></section>
      <div className="di-metrics">
        <Metric label="Version-pinned dependencies" value={normalizedExport.summary.dependencies} icon={Boxes}/>
        <Metric label="Advisories returned" value={normalizedExport.summary.advisories} icon={ShieldAlert} tone="amber"/>
        <Metric label="Reachable" value={classificationCounts.reachable} icon={Activity} tone="violet"/>
        <Metric label="Requires review" value={classificationCounts.review_required} icon={Activity} tone="violet"/>
        <Metric label="Unknown reachability" value={classificationCounts.unknown} icon={CircleHelp} tone="blue"/>
      </div>
      <section className="di-graph-panel">
        <div className="di-panel-heading"><div><span className="di-kicker">STATIC SOURCE INTELLIGENCE</span><h3>Multi-language call-graph coverage</h3><p>Static source analysis across supported Python, JavaScript/TypeScript and Java files.</p></div><span className="di-coverage-chip">{callGraph.parsed_files ?? 0} FILES PARSED</span></div>
        <div className="di-graph-flow">
          <div className="di-graph-node"><span><Radar size={17}/></span><strong>{graphEntryPoints.length}</strong><small>Entry points</small></div><div className="di-graph-link"><i/></div>
          <div className="di-graph-node"><span><Code2 size={17}/></span><strong>{callGraph.functions ?? 0}</strong><small>Functions</small></div><div className="di-graph-link"><i/></div>
          <div className="di-graph-node"><span><GitBranch size={17}/></span><strong>{callGraph.call_edges ?? 0}</strong><small>Resolved edges</small></div><div className="di-graph-link"><i/></div>
          <div className="di-graph-node"><span><Package size={17}/></span><strong>{Object.keys(graphImports).length}</strong><small>Imported roots</small></div>
        </div>
        <div className="di-graph-foot"><span><CheckCircle2 size={14}/> {callGraph.language || "Available"} static analyzers</span><span><AlertTriangle size={14}/> {graphParseErrors.length} parse issues</span></div>
        {graphEntryPoints.length > 0 && <div className="di-entrypoints"><strong>Detected entry points</strong>{graphEntryPoints.slice(0, 8).map((entry) => <code key={entry}>{entry}</code>)}</div>}
        <p className="di-coverage-note">{callGraph.coverage_note || "Static coverage is limited to supported source files and detected patterns."}</p>
      </section>
      <section className="di-advisory-panel">
        <div className="di-panel-heading"><div><span className="di-kicker">ADVISORY TRIAGE</span><h3>Dependency findings</h3><p>Package matches are not automatically treated as exploitable vulnerabilities.</p></div><div className="di-search"><Search size={15}/><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search CVE, package…"/></div></div>
        {filtered.length ? <div className="di-advisory-list">{filtered.map((item, index) => <article className={`di-advisory ${selected === index ? "is-open" : ""}`} key={`${item.id}-${item.package}-${index}`}>
          <button className="di-advisory-toggle" onClick={() => setSelected(selected === index ? null : index)}><span className="di-advisory-mark"><ShieldAlert size={17}/></span><span className="di-advisory-main"><strong>{item.id}</strong><small>{item.package}@{item.version} · {item.ecosystem}</small></span><StatePill state={item.reachability}/><ChevronDown size={16}/></button>
          {selected === index && <div className="di-advisory-detail"><p>{item.summary}</p><div className="di-reason"><strong>Why ARENA assigned this state</strong><span>{item.reachability_reason}</span></div>{item.evidence?.length > 0 && <div className="di-import-evidence"><strong>Reachability evidence</strong>{item.evidence.map((ev, i) => <code key={`${ev.file}-${ev.line}-${i}`}>{ev.file}:{ev.line} · {ev.caller} calls {ev.symbol}</code>)}</div>}{item.import_evidence?.length > 0 && <div className="di-import-evidence"><strong>Static import evidence</strong>{item.import_evidence.map((ev, i) => <code key={`${ev.file}-${ev.line}-${i}`}>{ev.file}:{ev.line} · {ev.kind} {ev.module}{ev.symbol ? `.${ev.symbol}` : ""}</code>)}</div>}{item.references?.map((url) => <a key={url} href={url} target="_blank" rel="noreferrer">Advisory reference <ArrowRight size={12}/></a>)}</div>}
        </article>)}</div> : <div className="di-empty"><ShieldCheck size={22}/><strong>{advisories.length ? "No matching advisories" : "No advisories returned"}</strong><p>{advisories.length ? "Try a different search." : "No advisory result was returned for the discovered pinned dependencies. This is not a guarantee that dependencies are vulnerability-free."}</p></div>}
      </section>
      <section className="di-limitations"><div><LockKeyhole size={16}/><strong>Analysis boundaries</strong></div><ul>{limitations.map((item) => <li key={item}>{item}</li>)}</ul></section>
    </div>}
  </div>;
}
