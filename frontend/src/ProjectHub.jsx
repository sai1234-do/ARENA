import { API_BASE_URL } from "./config/api.js";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, ArrowRight, Box, CheckCircle2, Clock3,  FolderGit2, HardDrive, RefreshCw, Search, ShieldCheck, Sparkles, AlertCircle } from "lucide-react";
import "./ProjectHub.css";

const API = API_BASE_URL;
const authHeaders = () => {
  const token = sessionStorage.getItem("arena.auth.token");
  return token ? { Authorization: `Bearer ${token}` } : {};
};
const dateLabel = value => {
  if (!value) return "Date unavailable";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Date unavailable" : date.toLocaleString();
};

export default function ProjectHub({ onOpenCopilot, onOpenDependency }) {
  const [projects, setProjects] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);

  const load = useCallback(async signal => {
    setLoading(true); setError("");
    try {
      const response = await fetch(`${API}/arena/dependency-intelligence/projects?limit=100`, { headers: authHeaders(), signal });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.detail || `Could not load workspace projects (${response.status}).`);
      setProjects(Array.isArray(payload.projects) ? payload.projects : []);
    } catch (err) {
      if (err.name !== "AbortError") setError(err.message || "Could not load projects.");
    } finally { if (!signal?.aborted) setLoading(false); }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    load(controller.signal);
    return () => controller.abort();
  }, [load, refreshKey]);

  const filtered = useMemo(() => projects.filter(item => `${item.filename} ${item.source?.repository || ""} ${item.examination || ""}`.toLowerCase().includes(query.toLowerCase())), [projects, query]);
  const available = projects.filter(item => item.source_available).length;
  const githubCount = projects.filter(item => item.source?.type === "github").length;

  return <main className="ph-shell">
    <header className="ph-hero">
      <div className="ph-hero-copy"><span className="ph-eyebrow"><FolderGit2 size={14}/> WORKSPACE SOURCE REGISTRY</span><h1>Your projects. One engineering workspace.</h1><p>Find completed project snapshots, understand where each came from, and open the right engineering workflow without uploading the same source again.</p></div>
      <div className="ph-hero-mark"><Box size={32}/><span>PROJECT<br/>HUB</span></div>
    </header>
    <section className="ph-metrics" aria-label="Project workspace summary">
      <article><span><FolderGit2 size={16}/> Saved snapshots</span><strong>{loading ? "—" : projects.length}</strong><small>Completed examinations</small></article>
      <article><span><CheckCircle2 size={16}/> Source available</span><strong>{loading ? "—" : available}</strong><small>Ready for connected workflows</small></article>
      <article><span><FolderGit2  size={16}/> GitHub sources</span><strong>{loading ? "—" : githubCount}</strong><small>Revision-pinned imports</small></article>
    </section>
    <section className="ph-toolbar"><div><span className="ph-eyebrow">PROJECT REGISTRY</span><h2>Saved project snapshots</h2><p>Workspace-scoped records from Security Command and Production Readiness.</p></div><div className="ph-tools"><label className="ph-search"><Search size={16}/><input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search projects…" aria-label="Search projects"/></label><button className="ph-refresh" onClick={() => setRefreshKey(v => v + 1)} disabled={loading}><RefreshCw size={15}/> Refresh</button></div></section>
    {error && <div className="ph-error"><AlertCircle size={17}/><span>{error}</span><button onClick={() => setRefreshKey(v => v + 1)}>Retry</button></div>}
    {loading ? <div className="ph-empty"><RefreshCw className="ph-spin" size={22}/><strong>Loading your project registry</strong><span>Retrieving workspace-owned snapshots…</span></div>
      : filtered.length ? <div className="ph-grid">{filtered.map(project => <article className="ph-project" key={project.assessment_id}>
        <div className="ph-project-top"><span className="ph-project-icon"><FolderGit2 size={19}/></span><span className={`ph-source-tag ${project.source?.type === "github" ? "is-github" : ""}`}>{project.source?.type === "github" ? <><FolderGit2 size={12}/> GitHub</> : <><FolderGit2 size={12}/> ZIP upload</>}</span></div>
        <h3 title={project.filename}>{project.filename}</h3>
        <p className="ph-repository">{project.source?.repository || "Uploaded project snapshot"}</p>
        <div className="ph-project-meta"><span><ShieldCheck size={13}/> {project.examination || "Project examination"}</span><span><Clock3 size={13}/> {dateLabel(project.created_at)}</span></div>
        <div className="ph-project-foot"><span className={project.source_available ? "ph-available" : "ph-unavailable"}><i/>{project.source_available ? "Source available" : "Snapshot unavailable"}</span><div><button className="ph-quiet-action" disabled={!project.source_available} onClick={() => onOpenCopilot(project)} title="Ask Copilot about this project"><Sparkles size={14}/> Copilot</button><button className="ph-primary-action" disabled={!project.source_available} onClick={() => onOpenDependency(project)}>Explore <ArrowRight size={14}/></button></div></div>
      </article>)}</div> : <div className="ph-empty"><FolderGit2 size={25}/><strong>{projects.length ? "No matching projects" : "Your project registry is ready"}</strong><span>{projects.length ? "Try a different search term." : "Complete a Security Command or Production Readiness examination. Its saved snapshot will appear here automatically."}</span></div>}
    <footer className="ph-note"><Activity size={15}/><span>Project Hub indexes completed, workspace-owned snapshots. It does not duplicate uploads, modify source code, or automatically run assessments.</span></footer>
  </main>;
}
