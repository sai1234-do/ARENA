import { API_BASE_URL } from "./config/api.js";
import { useEffect, useMemo, useState } from "react";
import { AlertCircle, ArrowUpRight, Bot, CircleHelp, Code2, FileCode2, LoaderCircle, Send, ShieldCheck, Sparkles, UserRound } from "lucide-react";
import "./ProjectCopilot.css";

const API = API_BASE_URL;
const starterPrompts = ["Explain the architecture and main request flow.", "Help me debug an error. What evidence should I collect?", "Review this design for performance and reliability risks.", "Help me plan the next engineering milestone."];
function preferenceKey() {
  try { const user = JSON.parse(sessionStorage.getItem("arena.auth.user") || "{}"); return `arena.copilot.preferences.v1.${user.workspace_id || "default"}`; }
  catch { return "arena.copilot.preferences.v1.default"; }
}
function readPreferences() {
  try { return JSON.parse(localStorage.getItem(preferenceKey()) || "{}"); }
  catch { return {}; }
}

function inlineMarkdown(text) {
  const parts = String(text ?? "").split(/(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g);
  return parts.map((part, index) => {
    if (part.startsWith("**") && part.endsWith("**")) return <strong key={index}>{part.slice(2, -2)}</strong>;
    if (part.startsWith("`") && part.endsWith("`")) return <code key={index}>{part.slice(1, -1)}</code>;
    if (part.startsWith("*") && part.endsWith("*")) return <em key={index}>{part.slice(1, -1)}</em>;
    return part;
  });
}

function AssistantMarkdown({ content }) {
  const normalized = String(content ?? "")
    .replace(/\\?\s*<br\s*\/?\s*>/gi, "\n")
    .replace(/\\([*_|#])/g, "$1")
    .replace(/\r\n?/g, "\n");
  const lines = normalized.split("\n");
  const blocks = [];
  let paragraph = [];
  let list = [];
  let listType = "ul";
  let code = null;
  let table = [];
  const flushParagraph = () => { if (paragraph.length) { blocks.push({ type: "p", text: paragraph.join(" ").trim() }); paragraph = []; } };
  const flushList = () => { if (list.length) { blocks.push({ type: listType, items: list }); list = []; } };
  const flushTable = () => { if (table.length) { blocks.push({ type: "table", rows: table }); table = []; } };
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (line.startsWith("```")) {
      flushParagraph(); flushList(); flushTable();
      if (code === null) code = [];
      else { blocks.push({ type: "code", text: code.join("\n") }); code = null; }
      continue;
    }
    if (code !== null) { code.push(rawLine); continue; }
    if (!line) { flushParagraph(); flushList(); flushTable(); continue; }
    if (/^\|.*\|$/.test(line)) {
      flushParagraph(); flushList();
      const cells = line.split("|").slice(1, -1).map(cell => cell.trim());
      if (!cells.every(cell => /^:?-{3,}:?$/.test(cell))) table.push(cells);
      continue;
    }
    flushTable();
    if (/^#{1,4}\s+/.test(line)) {
      flushParagraph(); flushList();
      const level = line.match(/^#+/)[0].length;
      blocks.push({ type: `h${Math.min(level, 3)}`, text: line.replace(/^#{1,4}\s+/, "") });
      continue;
    }
    if (/^(---+|___+|\*\*\*+)$/.test(line)) { flushParagraph(); flushList(); blocks.push({ type: "rule" }); continue; }
    const bullet = line.match(/^[-*+]\s+(.+)/);
    const numbered = line.match(/^\d+[.)]\s+(.+)/);
    if (bullet || numbered) {
      flushParagraph();
      const nextType = numbered ? "ol" : "ul";
      if (list.length && listType !== nextType) flushList();
      listType = nextType;
      list.push((bullet || numbered)[1]);
      continue;
    }
    flushList();
    paragraph.push(line);
  }
  flushParagraph(); flushList(); flushTable();
  if (code !== null) blocks.push({ type: "code", text: code.join("\n") });
  return <div className="pc-markdown">{blocks.map((block, index) => {
    if (block.type === "p") return <p key={index}>{inlineMarkdown(block.text)}</p>;
    if (block.type.startsWith("h")) { const Tag = block.type; return <Tag key={index}>{inlineMarkdown(block.text)}</Tag>; }
    if (block.type === "ul" || block.type === "ol") { const Tag = block.type; return <Tag key={index}>{block.items.map((item, i) => <li key={i}>{inlineMarkdown(item)}</li>)}</Tag>; }
    if (block.type === "code") return <pre key={index}><code>{block.text}</code></pre>;
    if (block.type === "table") return <div className="pc-table-wrap" key={index}><table><tbody>{block.rows.map((row, i) => <tr key={i}>{row.map((cell, j) => i === 0 ? <th key={j}>{inlineMarkdown(cell)}</th> : <td key={j}>{inlineMarkdown(cell)}</td>)}</tr>)}</tbody></table></div>;
    return <hr key={index}/>;
  })}</div>;
}

export default function ProjectCopilot({ initialProject = null }) {
  const [projects, setProjects] = useState([]);
  const [projectId, setProjectId] = useState(initialProject?.assessment_id || "");
  const [includeContext, setIncludeContext] = useState(Boolean(initialProject?.assessment_id && initialProject?.source_available));
  const [language, setLanguage] = useState(() => readPreferences().language || "English");
  const [experience, setExperience] = useState(() => readPreferences().experience || "Intermediate");
  const [verbosity, setVerbosity] = useState(() => readPreferences().verbosity || "Balanced");
  const [message, setMessage] = useState("");
  const [messages, setMessages] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const token = sessionStorage.getItem("arena.auth.token");
    if (!token) return;
    const controller = new AbortController();
    fetch(`${API}/arena/dependency-intelligence/projects?limit=100`, { headers: { Authorization: `Bearer ${token}` }, signal: controller.signal })
      .then(async response => { const payload = await response.json().catch(() => ({})); if (!response.ok) throw new Error(payload.detail || "Project list unavailable."); return payload.projects || []; })
      .then(items => {
        setProjects(items);
        const preferredId = initialProject?.assessment_id || "";
        const preferredProject = items.find(item => item.assessment_id === preferredId);
        const fallbackProject = items.find(item => item.source_available);
        setProjectId(current => current || preferredId || fallbackProject?.assessment_id || "");
        if (preferredId) setIncludeContext(Boolean(preferredProject?.source_available ?? initialProject?.source_available));
      })
      .catch(() => {});
    return () => controller.abort();
  }, [initialProject?.assessment_id]);

  useEffect(() => {
    if (initialProject?.assessment_id) {
      setProjectId(initialProject.assessment_id);
      setIncludeContext(Boolean(initialProject.source_available));
    }
  }, [initialProject?.assessment_id, initialProject?.source_available]);

  const selectedProject = useMemo(() => projects.find(item => item.assessment_id === projectId) || initialProject || null, [projects, projectId, initialProject]);
  useEffect(() => {
    try { localStorage.setItem(preferenceKey(), JSON.stringify({ language, experience, verbosity })); } catch { /* Preferences remain editable for this session if storage is unavailable. */ }
  }, [language, experience, verbosity]);
  const send = async text => {
    const question = String(text ?? message).trim();
    if (question.length < 3 || busy) return;
    if (includeContext && (!projectId || !selectedProject?.source_available)) { setError("Choose a project with an available source snapshot, or turn off project context."); return; }
    const userMessage = { role: "user", content: question };
    setMessages(current => [...current, userMessage]); setMessage(""); setError(""); setBusy(true);
    try {
      const token = sessionStorage.getItem("arena.auth.token");
      const response = await fetch(`${API}/arena/project-copilot/chat`, { method: "POST", headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify({ message: question, assessment_id: projectId || null, include_project_context: includeContext, language, experience, verbosity }) });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.detail || `Copilot request failed (${response.status}).`);
      setMessages(current => [...current, { role: "assistant", content: payload.answer, evidence: payload.evidence_files || [], contextMode: payload.context_mode }]);
    } catch (err) { setMessages(current => current.slice(0, -1)); setError(err.message || "Copilot could not answer. Please retry."); setMessage(question); }
    finally { setBusy(false); }
  };

  return <main className="pc-shell">
    <header className="pc-hero"><div><span className="pc-eyebrow"><Sparkles size={14}/> ARENA PROJECT COPILOT</span><h1>Your engineering partner, grounded in evidence.</h1><p>Debug, understand, plan, and improve software with practical guidance. Copilot is read-only: it never edits files, runs commands, or installs packages.</p></div><div className="pc-hero-icon"><Bot size={30}/><span>READ-ONLY<br/>ASSISTANT</span></div></header>
    <div className="pc-layout">
      <aside className="pc-context-panel"><div className="pc-panel-title"><Code2 size={16}/><strong>Working context</strong></div>
        <label className="pc-field"><span>Project snapshot</span><select value={projectId} onChange={e => {
          const nextId = e.target.value;
          const nextProject = projects.find(item => item.assessment_id === nextId) || (initialProject?.assessment_id === nextId ? initialProject : null);
          setProjectId(nextId);
          setIncludeContext(Boolean(nextProject?.source_available));
          setError("");
        }}><option value="">No project selected</option>{projects.map(project => <option key={project.assessment_id} value={project.assessment_id} disabled={!project.source_available}>{project.filename}{project.source_available ? "" : " · unavailable"}</option>)}</select></label>
        <label className={`pc-consent ${includeContext ? "is-enabled" : ""}`}><input type="checkbox" checked={includeContext} onChange={e => setIncludeContext(e.target.checked)}/><span><strong>Include project source context</strong><small>A selected snapshot is included automatically. A small, redacted source sample is sent to the configured Groq model for this request. Turn this off for a general answer. No files are executed or modified.</small></span></label>
        <div className="pc-divider"/>
        <div className="pc-panel-title"><UserRound size={16}/><strong>Response preferences</strong></div>
        <label className="pc-field"><span>Language</span><select value={language} onChange={e => setLanguage(e.target.value)}><option>English</option><option>Hindi</option><option>Telugu</option></select></label>
        <label className="pc-field"><span>Experience level</span><select value={experience} onChange={e => setExperience(e.target.value)}><option>Beginner</option><option>Intermediate</option><option>Advanced</option></select></label>
        <label className="pc-field"><span>Detail level</span><select value={verbosity} onChange={e => setVerbosity(e.target.value)}><option>Concise</option><option>Balanced</option><option>Detailed</option></select></label>
        <div className="pc-readonly-note"><ShieldCheck size={15}/><span>Approval-first workflow. Suggestions only—no actions are taken on your behalf.</span></div>
      </aside>
      <section className="pc-chat"><div className="pc-chat-head"><div><span className="pc-live-dot"/><strong>Engineering conversation</strong><small>{includeContext && selectedProject ? `Context enabled · ${selectedProject.filename}` : "General engineering mode"}</small></div><span className="pc-model-tag">ARENA · CONFIGURED MODEL</span></div>
        <div className="pc-thread" aria-live="polite">
          {messages.length === 0 && <div className="pc-welcome"><div className="pc-welcome-icon"><Bot size={26}/></div><h2>What are we solving today?</h2><p>Ask one clear question. Add a project snapshot when you want feedback grounded in your code.</p><div className="pc-starters">{starterPrompts.map(prompt => <button key={prompt} onClick={() => send(prompt)} disabled={busy}>{prompt}<ArrowUpRight size={14}/></button>)}</div></div>}
          {messages.map((item, index) => <article className={`pc-message pc-${item.role}`} key={`${item.role}-${index}`}><span className="pc-message-avatar">{item.role === "assistant" ? <Bot size={16}/> : <UserRound size={16}/>}</span><div className="pc-message-body"><span className="pc-message-label">{item.role === "assistant" ? "ARENA COPILOT" : "YOU"}</span><div className="pc-message-content">{item.role === "assistant" ? <AssistantMarkdown content={item.content}/> : <p>{item.content}</p>}</div>{item.evidence?.length > 0 && <div className="pc-evidence"><strong><FileCode2 size={13}/> Evidence sample</strong>{item.evidence.map(file => <code key={file}>{file}</code>)}</div>}</div></article>)}
          {busy && <div className="pc-thinking"><LoaderCircle size={17}/><span>Reviewing your question{includeContext ? " and bounded project context" : ""}…</span></div>}
          {error && <div className="pc-error"><AlertCircle size={15}/>{error}<button onClick={() => send(message)}>Retry</button></div>}
        </div>
        <form className="pc-composer" onSubmit={event => { event.preventDefault(); send(); }}><textarea value={message} onChange={e => setMessage(e.target.value)} placeholder="Describe the problem, paste an error, or ask an engineering question…" rows={3} maxLength={5000} disabled={busy}/><div className="pc-composer-foot"><span><CircleHelp size={13}/> Never paste passwords, API keys, or private credentials.</span><button type="submit" disabled={busy || message.trim().length < 3}>{busy ? <LoaderCircle className="pc-spin" size={16}/> : <Send size={16}/>} Send</button></div></form>
      </section>
    </div>
  </main>;
}
