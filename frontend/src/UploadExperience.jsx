import { API_BASE_URL } from "./config/api.js";
import { useCallback, useEffect, useState } from "react";

// Vite injects VITE_API_BASE_URL at build time for deployed environments.
const API_URL = API_BASE_URL;
const DEFAULT_LIMIT = 300 * 1024 * 1024;

export function useWorkspaceUsage() {
  const [usage, setUsage] = useState({
    loading: true,
    error: "",
    used_bytes: 0,
    limit_bytes: DEFAULT_LIMIT,
    remaining_bytes: DEFAULT_LIMIT,
  });

  const refresh = useCallback(async () => {
    setUsage((current) => ({ ...current, loading: true, error: "" }));
    try {
      const token = sessionStorage.getItem("arena.auth.token");
      const response = await fetch(`${API_URL}/arena/usage`, {
        method: "GET",
        credentials: "include",
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          response.status === 401
            ? "Your ARENA session expired. Sign in again."
            : payload.detail || "Could not load workspace storage."
        );
      }
      setUsage({ ...payload, loading: false, error: "" });
      return payload;
    } catch (error) {
      setUsage((current) => ({
        ...current,
        loading: false,
        error: error.message || "Could not load workspace storage.",
      }));
      return null;
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const usedBytes = Number(usage.used_bytes || 0);
  const limitBytes = Number(usage.limit_bytes || DEFAULT_LIMIT);
  const remainingBytes = Math.max(
    0,
    Number(usage.remaining_bytes ?? limitBytes - usedBytes)
  );

  return {
    ...usage,
    usedBytes,
    limitBytes,
    remainingBytes,
    refresh,
  };
}

export function formatUploadBytes(bytes) {
  const value = Number(bytes);
  if (!Number.isFinite(value) || value < 0) return "Unavailable";
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

export default function UploadExperience({
  mode = "quota",
  usage,
  sizeBytes = null,
  sourceType = "zip",
  sourceName = "",
  successMessage = "",
  onClose,
}) {
  const [visible, setVisible] = useState(true);

  useEffect(() => {
    if (mode !== "toast" || !visible) return undefined;
    const timer = window.setTimeout(() => {
      setVisible(false);
      onClose?.();
    }, 7000);
    return () => window.clearTimeout(timer);
  }, [mode, visible, onClose]);

  if (mode === "toast") {
    if (!visible) return null;
    return (
      <>
        <style>{`
          .arena-upload-toast{position:fixed;z-index:10050;right:24px;top:24px;display:flex;align-items:center;gap:12px;width:min(430px,calc(100vw - 32px));padding:15px 16px;border:1px solid #5dd6b455;border-radius:15px;background:linear-gradient(135deg,#102c32,#142b40);box-shadow:0 18px 55px #0008;color:#eefcf7;animation:arenaUploadToastIn .25s ease-out}
          .arena-upload-toast-icon{display:grid;place-items:center;flex:0 0 32px;height:32px;border-radius:50%;background:#2a9d78;color:#fff;font-weight:900}
          .arena-upload-toast-copy{display:grid;gap:3px;min-width:0;flex:1}
          .arena-upload-toast-copy strong{font-size:13px}
          .arena-upload-toast-copy span{font-size:11px;line-height:1.45;color:#b9d3d1;overflow-wrap:anywhere}
          .arena-upload-toast button{border:0;background:transparent;color:#b9d3d1;font-size:22px;cursor:pointer}
          @keyframes arenaUploadToastIn{from{opacity:0;transform:translateY(-8px)}to{opacity:1;transform:translateY(0)}}
          @media(max-width:600px){.arena-upload-toast{right:12px;top:12px}}
        `}</style>
        <div className="arena-upload-toast" role="status" aria-live="polite">
        <span className="arena-upload-toast-icon">✓</span>
        <div className="arena-upload-toast-copy">
          <strong>{sourceType === "github" ? "GitHub snapshot queued" : "Project uploaded successfully"}</strong>
          <span>{successMessage || sourceName || "Your project is ready in ARENA."}</span>
        </div>
        <button
          type="button"
          aria-label="Dismiss notification"
          onClick={() => {
            setVisible(false);
            onClose?.();
          }}
        >
          ×
        </button>
        </div>
      </>
    );
  }

  if (!usage) return null;

  const hasEstimate =
    sizeBytes !== null &&
    sizeBytes !== undefined &&
    Number.isFinite(Number(sizeBytes)) &&
    Number(sizeBytes) >= 0;
  const size = hasEstimate ? Number(sizeBytes) : null;
  const exceeds = hasEstimate && !usage.loading && size > usage.remainingBytes;
  const percent = usage.limitBytes > 0
    ? Math.min(100, (usage.usedBytes / usage.limitBytes) * 100)
    : 0;
  const isGithub = sourceType === "github";

  return (
    <section className="arena-upload-quota" aria-label="Workspace storage preview">
      <style>{`
        .arena-upload-quota{margin:14px 0 18px;padding:15px 17px;border:1px solid rgba(113,220,225,.22);border-radius:14px;background:linear-gradient(135deg,rgba(14,31,49,.96),rgba(15,48,62,.88));color:#e8f3fb;text-align:left}
        .arena-upload-quota-head,.arena-upload-quota-row{display:flex;align-items:center;justify-content:space-between;gap:12px}
        .arena-upload-quota-kicker{font-size:10px;letter-spacing:.13em;font-weight:800;color:#7ddde0}
        .arena-upload-quota-title{font-size:13px;font-weight:750;margin-top:4px}
        .arena-upload-quota-size{font-size:15px;font-weight:800;white-space:nowrap}
        .arena-upload-quota-meter{height:6px;margin:12px 0 9px;border-radius:99px;background:#ffffff18;overflow:hidden}
        .arena-upload-quota-meter span{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,#45c6c8,#83e1c3)}
        .arena-upload-quota-row{font-size:11px;color:#b9cbd8;flex-wrap:wrap}
        .arena-upload-quota-row strong{color:#f1f8fc}
        .arena-upload-quota-note{font-size:11px;line-height:1.5;color:#9fb5c5;margin:10px 0 0}
        .arena-upload-quota-alert{display:flex;gap:8px;align-items:flex-start;margin-top:10px;padding:9px 11px;border:1px solid #fb8c8c55;border-radius:9px;background:#7f252522;color:#ffc1c1;font-size:11px;line-height:1.45}
        .arena-upload-quota-unknown{color:#f4d69a}
        .arena-upload-toast{position:fixed;z-index:10050;right:24px;top:24px;display:flex;align-items:center;gap:12px;width:min(430px,calc(100vw - 32px));padding:15px 16px;border:1px solid #5dd6b455;border-radius:15px;background:linear-gradient(135deg,#102c32,#142b40);box-shadow:0 18px 55px #0008;color:#eefcf7;animation:arenaUploadToastIn .25s ease-out}
        .arena-upload-toast-icon{display:grid;place-items:center;flex:0 0 32px;height:32px;border-radius:50%;background:#2a9d78;color:#fff;font-weight:900}
        .arena-upload-toast-copy{display:grid;gap:3px;min-width:0;flex:1}
        .arena-upload-toast-copy strong{font-size:13px}
        .arena-upload-toast-copy span{font-size:11px;line-height:1.45;color:#b9d3d1;overflow-wrap:anywhere}
        .arena-upload-toast button{border:0;background:transparent;color:#b9d3d1;font-size:22px;cursor:pointer}
        @keyframes arenaUploadToastIn{from{opacity:0;transform:translateY(-8px)}to{opacity:1;transform:translateY(0)}}
        @media(max-width:600px){.arena-upload-toast{right:12px;top:12px}.arena-upload-quota{padding:13px}}
      `}</style>
      <div className="arena-upload-quota-head">
        <div>
          <div className="arena-upload-quota-kicker">WORKSPACE STORAGE CHECK</div>
          <div className="arena-upload-quota-title">
            {sourceName || (isGithub ? "Selected GitHub repository" : "Selected ZIP archive")}
          </div>
        </div>
        <div className="arena-upload-quota-size">
          {hasEstimate ? formatUploadBytes(size) : <span className="arena-upload-quota-unknown">Size unavailable</span>}
        </div>
      </div>
      <div className="arena-upload-quota-meter">
        <span style={{ width: `${percent}%` }} />
      </div>
      <div className="arena-upload-quota-row">
        <span>Used <strong>{usage.loading ? "…" : formatUploadBytes(usage.usedBytes)}</strong></span>
        <span>Available <strong>{usage.loading ? "…" : formatUploadBytes(usage.remainingBytes)}</strong></span>
        <span>Limit <strong>{formatUploadBytes(usage.limitBytes)}</strong></span>
      </div>
      {usage.error && <p className="arena-upload-quota-note">{usage.error}</p>}
      {exceeds ? (
        <div className="arena-upload-quota-alert">
          <strong>!</strong>
          <span>This {isGithub ? "repository estimate" : "ZIP archive"} is larger than your remaining storage. Free workspace space or choose a smaller source before continuing.</span>
        </div>
      ) : (
        <p className="arena-upload-quota-note">
          {hasEstimate
            ? isGithub
              ? "GitHub repository size is an estimate from repository metadata. ARENA checks actual stored usage on the server."
              : "This is the compressed ZIP size. Extracted project size can differ; ARENA enforces the actual 300 MiB workspace quota on the server."
            : isGithub
              ? "GitHub did not provide a repository size estimate. The server will enforce the 300 MiB workspace quota when the snapshot is created."
              : "Select a ZIP to preview its size against your remaining 300 MiB workspace storage."}
        </p>
      )}
    </section>
  );
}
