import { API_BASE_URL } from "./config/api.js";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Globe2, ShieldCheck, Save, RefreshCw, Copy, ExternalLink, FileJson2, Activity, AlertCircle, CheckCircle2 } from "lucide-react";
import "./TrustCenterManager.css";

const API = `${API_BASE_URL}/arena/trust-center`;
const emptySettings = {
  slug: "", display_name: "", description: "", logo_url: "",
  website_url: "", contact_email: "", accent_color: "#7c8cff", enabled: false,
};

function authHeaders(json = false) {
  const token = sessionStorage.getItem("arena.auth.token");
  return {
    ...(json ? { "Content-Type": "application/json" } : {}),
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };
}
function publicApiUrl(slug) {
  return `${API}/public/${encodeURIComponent(slug)}`;
}
function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export default function TrustCenterManager() {
  const [settings, setSettings] = useState(emptySettings);
  const [documents, setDocuments] = useState([]);
  const [events, setEvents] = useState([]);
  const [states, setStates] = useState({});
  const [role, setRole] = useState("owner");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await fetch(`${API}/overview`, { headers: authHeaders() });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not load Trust Center settings.");
      const current = data.settings || null;
      setSettings(current ? {
        ...emptySettings, ...current,
        logo_url: current.logo_url || "", website_url: current.website_url || "",
        contact_email: current.contact_email || "",
      } : emptySettings);
      setDocuments(data.published_documents || []);
      setEvents(data.events || []);
      setStates(data.document_states || {});
      setRole(data.workspace_role || "owner");
    } catch (e) {
      setError(typeof e.message === "string" ? e.message : "Could not load Trust Center.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void Promise.resolve().then(load); }, [load]);

  const update = (key, value) => setSettings(old => ({ ...old, [key]: value }));

  const save = async event => {
    event.preventDefault();
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const payload = {
        ...settings,
        slug: settings.slug.trim().toLowerCase(),
        display_name: settings.display_name.trim(),
        description: settings.description.trim(),
        logo_url: settings.logo_url.trim() || null,
        website_url: settings.website_url.trim() || null,
        contact_email: settings.contact_email.trim() || null,
      };
      const response = await fetch(`${API}/settings`, {
        method: "PUT", headers: authHeaders(true), body: JSON.stringify(payload),
      });
      const data = await response.json();
      if (!response.ok) {
        const detail = data.detail;
        throw new Error(typeof detail === "string" ? detail : detail?.message || "Could not save Trust Center settings.");
      }
      setSettings({ ...emptySettings, ...data.settings });
      setNotice("Trust Center settings saved.");
      await load();
    } catch (e) {
      setError(typeof e.message === "string" ? e.message : "Could not save Trust Center settings.");
    } finally {
      setSaving(false);
    }
  };

  const publicUrl = useMemo(() => settings.slug ? publicApiUrl(settings.slug) : "", [settings.slug]);
  const publicWebsiteUrl = useMemo(() => settings.slug ? `${window.location.origin}/trust/${encodeURIComponent(settings.slug)}` : "", [settings.slug]);
  const copyUrl = async (value, label) => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setNotice(`${label} copied. This is a local development URL until ARENA is deployed.`);
    } catch {
      setError("Clipboard access was blocked. Copy the URL shown in the preview instead.");
    }
  };

  return <main className="trust-page">
    <header className="trust-header">
      <div className="trust-eyebrow"><span /> CUSTOMER TRANSPARENCY <i /> WORKSPACE TRUST CENTER</div>
      <div className="trust-title-row">
        <div>
          <h1>Trust <em>Center</em></h1>
          <p>Configure your public security disclosure profile and manage approved OpenVEX publications.</p>
        </div>
        <div className={`trust-state ${settings.enabled ? "is-enabled" : ""}`}>
          <span /> {settings.enabled ? "PUBLIC ACCESS ENABLED" : "NOT PUBLIC"}
        </div>
      </div>
    </header>

    {error && <div className="trust-alert error"><AlertCircle size={16}/>{error}</div>}
    {notice && <div className="trust-alert success"><CheckCircle2 size={16}/>{notice}</div>}

    <section className="trust-summary-grid">
      <article><span>Published disclosures</span><strong>{documents.length}</strong><small>Approved and currently public</small></article>
      <article><span>Draft documents</span><strong>{states.DRAFT ?? 0}</strong><small>Not yet submitted for review</small></article>
      <article><span>In review</span><strong>{states.IN_REVIEW ?? 0}</strong><small>Awaiting reviewer decision</small></article>
      <article><span>Workspace role</span><strong className="trust-role">{role}</strong><small>{role === "owner" ? "Can manage Trust Center" : "Read-only settings access"}</small></article>
    </section>

    <div className="trust-layout">
      <section className="trust-panel">
        <div className="trust-panel-heading">
          <div><span className="trust-icon"><Globe2 size={18}/></span><div><h2>Public profile</h2><p>Workspace-specific identity and visibility.</p></div></div>
          <button type="button" className="trust-refresh" onClick={load} disabled={loading}><RefreshCw size={15}/> Refresh</button>
        </div>
        {loading ? <div className="trust-loading">Loading Trust Center…</div> : <form onSubmit={save} className="trust-form">
          <label>Company / workspace name<input value={settings.display_name} onChange={e => update("display_name", e.target.value)} placeholder="Acme Security" maxLength={120} required disabled={role !== "owner"}/></label>
          <label>Public URL slug<div className="trust-slug"><span>/public/</span><input value={settings.slug} onChange={e => update("slug", e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, ""))} placeholder="acme-security" minLength={3} maxLength={48} required disabled={role !== "owner"}/></div><small>3–48 lowercase letters, numbers or hyphens. Must be unique.</small></label>
          <label>Company description<textarea value={settings.description} onChange={e => update("description", e.target.value)} placeholder="Security advisories, vulnerability disclosures and product security updates." rows={4} maxLength={1000} disabled={role !== "owner"}/></label>
          <div className="trust-two-fields">
            <label>Logo URL (HTTPS)<input type="url" value={settings.logo_url} onChange={e => update("logo_url", e.target.value)} placeholder="https://example.com/logo.png" disabled={role !== "owner"}/></label>
            <label>Website URL (HTTPS)<input type="url" value={settings.website_url} onChange={e => update("website_url", e.target.value)} placeholder="https://example.com" disabled={role !== "owner"}/></label>
          </div>
          <div className="trust-two-fields">
            <label>Security contact email<input type="email" value={settings.contact_email} onChange={e => update("contact_email", e.target.value)} placeholder="security@example.com" disabled={role !== "owner"}/></label>
            <label>Brand accent<input className="trust-color" type="color" value={settings.accent_color} onChange={e => update("accent_color", e.target.value)} disabled={role !== "owner"}/></label>
          </div>
          <label className="trust-toggle">
            <input type="checkbox" checked={Boolean(settings.enabled)} onChange={e => update("enabled", e.target.checked)} disabled={role !== "owner"}/>
            <span><strong>Enable public Trust Center</strong><small>Only published and independently approved OpenVEX documents will be visible.</small></span>
          </label>
          <div className="trust-form-footer">
            <span><ShieldCheck size={15}/> Private evidence and reviewer notes are never included.</span>
            <button type="submit" disabled={saving || loading || role !== "owner"}><Save size={15}/>{saving ? "Saving…" : "Save settings"}</button>
          </div>
        </form>}
      </section>

      <aside className="trust-side">
        <section className="trust-panel trust-preview">
          <div className="trust-panel-heading"><div><span className="trust-icon"><Globe2 size={18}/></span><div><h2>Public endpoint</h2><p>Read-only disclosure index.</p></div></div></div>
          {settings.slug ? <>
            <div className="trust-public-site-preview">
              <span>PUBLIC WEBSITE</span>
              <div className="trust-url">{publicWebsiteUrl}</div>
              <div className="trust-preview-actions">
                <button type="button" onClick={() => copyUrl(publicWebsiteUrl, "Public website URL")}><Copy size={14}/> Copy website link</button>
                <a href={publicWebsiteUrl} target="_blank" rel="noreferrer"><ExternalLink size={14}/> Open website</a>
              </div>
            </div>
            <div className="trust-public-site-preview trust-api-preview">
              <span>PUBLIC JSON API</span>
              <div className="trust-url">{publicUrl}</div>
              <div className="trust-preview-actions">
                <button type="button" onClick={() => copyUrl(publicUrl, "Public API URL")}><Copy size={14}/> Copy API URL</button>
                <a href={publicUrl} target="_blank" rel="noreferrer"><ExternalLink size={14}/> Open API</a>
              </div>
            </div>
            {!settings.enabled && <p className="trust-warning">Enable the Trust Center to make these public endpoints accessible.</p>}
            <small className="trust-local-note">The website is served by this frontend and reads approved disclosures from the public API. Local URLs become customer-accessible after deployment behind your public domain.</small>
          </> : <p className="trust-empty">Save a public URL slug to generate your Trust Center endpoint.</p>}
        </section>

        <section className="trust-panel">
          <div className="trust-panel-heading"><div><span className="trust-icon"><FileJson2 size={18}/></span><div><h2>Published OpenVEX</h2><p>Managed from OpenVEX Management.</p></div></div></div>
          {documents.length ? <div className="trust-doc-list">{documents.map(doc => <article key={doc.document_id}>
            <div><strong>{doc.title}</strong><small>Version {doc.version} · {formatDate(doc.published_at)}</small></div>
            <span><CheckCircle2 size={14}/> Public</span>
          </article>)}</div> : <p className="trust-empty">No disclosures are published yet. Approve a document with an independent reviewer, then publish it in OpenVEX Management.</p>}
        </section>

        <section className="trust-panel">
          <div className="trust-panel-heading"><div><span className="trust-icon"><Activity size={18}/></span><div><h2>Recent activity</h2><p>Trust Center configuration audit.</p></div></div></div>
          {events.length ? <div className="trust-event-list">{events.slice(0,6).map(event => <article key={event.event_id}><strong>{event.event_type.replaceAll("_"," ")}</strong><small>{formatDate(event.created_at)}</small></article>)}</div> : <p className="trust-empty">Configuration changes will appear here.</p>}
        </section>
      </aside>
    </div>
  </main>;
}
