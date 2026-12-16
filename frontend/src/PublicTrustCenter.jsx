import { API_BASE_URL } from "./config/api.js";
import { useEffect, useMemo, useState } from "react";
import {
  ArrowLeft, BadgeCheck, ChevronRight, Download, ExternalLink, FileJson2, Globe2, Mail, RefreshCw,
  Shield, ShieldCheck, TriangleAlert,
} from "lucide-react";
import "./PublicTrustCenter.css";

const API = API_BASE_URL;

function safeDate(value) {
  if (!value) return "Date unavailable";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Date unavailable" : date.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}
function statusLabel(value) {
  return String(value || "under_investigation").replaceAll("_", " ").replace(/\b\w/g, letter => letter.toUpperCase());
}
function statusClass(value) {
  return String(value || "under_investigation").toLowerCase().replaceAll("_", "-");
}
function getDocumentId(path) {
  const match = path.match(/\/disclosures\/([^/]+)\/?$/);
  return match ? decodeURIComponent(match[1]) : "";
}
function getProductId(product) {
  return product?.["@id"] || product?.identifiers?.[0]?.["@id"] || product?.identifiers?.[0]?.id || "Product not specified";
}

function PublicHeader({ profile, slug, activeDocument }) {
  return <header className="public-trust-nav">
    <a className="public-trust-brand" href={`/trust/${encodeURIComponent(slug)}`}>
      {profile?.logo_url ? <img src={profile.logo_url} alt="" onError={event => { event.currentTarget.style.display = "none"; }} /> : <span className="public-trust-brand-mark"><ShieldCheck size={21}/></span>}
      <span><strong>{profile?.display_name || "Security Trust Center"}</strong><small>SECURITY & TRANSPARENCY</small></span>
    </a>
    <div className="public-trust-nav-right"><span><i/> PUBLIC DISCLOSURES</span>{activeDocument && <a href={`/trust/${encodeURIComponent(slug)}`}>All disclosures</a>}</div>
  </header>;
}

function DisclosureCard({ document, slug }) {
  const id = document.openvex_json?.split("/").pop()?.replace(/\.json$/, "") || "";
  return <a className="public-disclosure-card" href={`/trust/${encodeURIComponent(slug)}/disclosures/${encodeURIComponent(id)}`}>
    <div className="public-disclosure-icon"><FileJson2 size={19}/></div>
    <div className="public-disclosure-main"><div className="public-disclosure-meta"><span>OPENVEX DISCLOSURE</span><span>VERSION {document.version}</span></div><h3>{document.title || "Security disclosure"}</h3><p>Published {safeDate(document.published_at)}</p></div>
    <ChevronRight className="public-disclosure-arrow" size={19}/>
  </a>;
}

function DisclosureDetail({ document, slug, publicDocumentPath }) {
  const statements = Array.isArray(document?.statements) ? document.statements : [];
  const downloadUrl = `${API}${publicDocumentPath}`;
  return <>
    <a className="public-back-link" href={`/trust/${encodeURIComponent(slug)}`}><ArrowLeft size={15}/> Back to all disclosures</a>
    <section className="public-detail-hero"><div className="public-kicker">OPENVEX · VERSION {document.version ?? "—"}</div><h1>Vulnerability <em>disclosure</em></h1><p>Machine-readable security status statements published by this workspace.</p><div className="public-detail-actions"><a href={downloadUrl} target="_blank" rel="noreferrer"><FileJson2 size={15}/> View JSON</a><a href={downloadUrl} download><Download size={15}/> Download JSON</a></div></section>
    <section className="public-document-meta"><div><span>AUTHOR</span><strong>{document.author || "Not specified"}</strong></div><div><span>AUTHOR ROLE</span><strong>{document.role || "Not specified"}</strong></div><div><span>DOCUMENT VERSION</span><strong>{document.version ?? "—"}</strong></div><div><span>LAST UPDATED</span><strong>{safeDate(document.last_updated || document.timestamp)}</strong></div></section>
    <div className="public-section-heading"><div><span>DISCLOSURE CONTENT</span><h2>{statements.length} {statements.length === 1 ? "statement" : "statements"}</h2></div><span className="public-readonly"><Shield size={13}/> Published · Read only</span></div>
    {statements.length ? <div className="public-statement-list">{statements.map((statement, index) => <article className="public-statement" key={`${statement.vulnerability?.name || "vulnerability"}-${index}`}>
      <div className="public-statement-top"><span>STATEMENT {String(index + 1).padStart(2, "0")}</span><span className={`public-status status-${statusClass(statement.status)}`}>{statusLabel(statement.status)}</span></div>
      <h3>{statement.vulnerability?.name || "Vulnerability not specified"}</h3>
      {statement.vulnerability?.description && <p className="public-vuln-description">{statement.vulnerability.description}</p>}
      {statement.vulnerability?.aliases?.length > 0 && <div className="public-aliases">{statement.vulnerability.aliases.map(alias => <span key={alias}>{alias}</span>)}</div>}
      <div className="public-product-block"><span>PRODUCTS</span>{(statement.products || []).map((product, productIndex) => <code key={`${getProductId(product)}-${productIndex}`}>{getProductId(product)}</code>)}</div>
      {statement.justification && <div className="public-statement-note"><span>JUSTIFICATION</span><p>{statusLabel(statement.justification)}</p></div>}
      {statement.action_statement && <div className="public-statement-note"><span>ACTION STATEMENT</span><p>{statement.action_statement}</p></div>}
      {statement.impact_statement && <div className="public-statement-note"><span>IMPACT STATEMENT</span><p>{statement.impact_statement}</p></div>}
      {statement.status_notes && <div className="public-statement-note"><span>STATUS NOTES</span><p>{statement.status_notes}</p></div>}
    </article>)}</div> : <div className="public-empty"><FileJson2 size={23}/><strong>No statements in this disclosure</strong></div>}
    <p className="public-machine-note">This page presents the published OpenVEX document. For automated integrations, use the original JSON representation.</p>
  </>;
}

export default function PublicTrustCenter() {
  const path = window.location.pathname;
  const segments = path.split("/").filter(Boolean);
  const slug = segments[1] || "";
  const documentId = getDocumentId(path);
  const [index, setIndex] = useState(null);
  const [document, setDocument] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [retryKey, setRetryKey] = useState(0);
  const profile = index?.trust_center;
  const publicDocumentPath = useMemo(() => {
    if (!documentId || !slug) return "";
    return `/arena/trust-center/public/${encodeURIComponent(slug)}/documents/${encodeURIComponent(documentId)}.json`;
  }, [documentId, slug]);

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true); setError(""); setIndex(null); setDocument(null);
      try {
        if (!slug) throw new Error("This Trust Center address is incomplete.");
        const response = await fetch(`${API}/arena/trust-center/public/${encodeURIComponent(slug)}`, { headers: { Accept: "application/json" } });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(response.status === 404 ? "This Trust Center is unavailable or is not publicly enabled." : "The Trust Center could not be loaded. Please try again.");
        if (!active) return;
        setIndex(payload);
        if (documentId) {
          const detailResponse = await fetch(`${API}${publicDocumentPath}`, { headers: { Accept: "application/json" } });
          const detail = await detailResponse.json().catch(() => ({}));
          if (!detailResponse.ok) throw new Error(detailResponse.status === 404 ? "This disclosure is unavailable or is no longer published." : "The disclosure could not be loaded. Please try again.");
          if (active) setDocument(detail);
        }
      } catch (loadError) {
        if (active) setError(loadError?.message || "The Trust Center could not be loaded.");
      } finally { if (active) setLoading(false); }
    };
    void load();
    return () => { active = false; };
  }, [slug, documentId, publicDocumentPath, retryKey]);

  const docs = index?.documents || [];
  const accent = /^#[0-9a-fA-F]{6}$/.test(profile?.accent_color || "") ? profile.accent_color : "#7abaff";

  return <main className="public-trust-site" style={{ "--public-accent": accent }}>
    <PublicHeader profile={profile} slug={slug} activeDocument={Boolean(documentId)}/>
    <div className="public-trust-container">
      {loading ? <div className="public-loading"><span className="public-spinner"/><strong>Loading security disclosures</strong><p>Retrieving published information from the Trust Center.</p></div> : error ? <section className="public-error"><span><TriangleAlert size={22}/></span><div className="public-kicker">TRUST CENTER UNAVAILABLE</div><h1>We couldn't load this page.</h1><p>{error}</p><button onClick={() => setRetryKey(value => value + 1)}><RefreshCw size={15}/> Try again</button></section> : <>
        {documentId && document ? <DisclosureDetail document={document} slug={slug} publicDocumentPath={publicDocumentPath}/> : !documentId && profile ? <>
          <section className="public-hero">
            <div className="public-kicker"><span/> CUSTOMER SECURITY & TRANSPARENCY</div>
            <h1>Trust through<br/><em>transparency.</em></h1>
            <p>{profile.description || `${profile.display_name} shares security disclosures and vulnerability status updates through this public Trust Center.`}</p>
            <div className="public-hero-assurance"><span><BadgeCheck size={16}/> Published disclosures</span><span><ShieldCheck size={16}/> Independently reviewed</span></div>
            <div className="public-hero-orbit"><div className="public-orbit-ring ring-one"/><div className="public-orbit-ring ring-two"/><div className="public-orbit-core"><ShieldCheck size={38}/></div><span className="orbit-node node-a"/><span className="orbit-node node-b"/><span className="orbit-node node-c"/></div>
          </section>
          <section className="public-trust-stats"><div><span>PUBLIC DISCLOSURES</span><strong>{docs.length}</strong></div><div><span>DISCLOSURE FORMAT</span><strong>OpenVEX 0.2.0</strong></div><div><span>ACCESS</span><strong><i/> Public</strong></div></section>
          <section className="public-disclosures-section"><div className="public-section-heading"><div><span>SECURITY TRANSPARENCY</span><h2>Published disclosures</h2><p>Review vulnerability status statements and download their machine-readable records.</p></div><span className="public-doc-count">{docs.length} PUBLISHED</span></div>
            {docs.length ? <div className="public-disclosure-list">{docs.map((item, itemIndex) => <DisclosureCard key={`${item.openvex_json}-${itemIndex}`} document={item} slug={slug}/>)}</div> : <div className="public-empty"><FileJson2 size={23}/><strong>No public disclosures yet</strong><p>Published security statements will appear here when available.</p></div>}
          </section>
        </> : null}
      </>}
    </div>
    {!loading && !error && profile && <footer className="public-trust-footer"><div className="public-footer-brand"><span className="public-trust-brand-mark"><ShieldCheck size={17}/></span><span><strong>{profile.display_name}</strong><small>SECURITY TRUST CENTER</small></span></div><div className="public-footer-links">{profile.website_url && <a href={profile.website_url} target="_blank" rel="noreferrer"><Globe2 size={14}/> Website <ExternalLink size={12}/></a>}{profile.contact_email && <a href={`mailto:${profile.contact_email}`}><Mail size={14}/> Security contact</a>}</div><span className="public-footer-powered">Powered by ARENA</span></footer>}
  </main>;
}
