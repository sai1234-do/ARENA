
import { API_BASE_URL } from "./config/api.js";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity, AlertTriangle, ArrowRight, CheckCircle2, Clock3, Code2,
  Download, GitPullRequest, Network, RefreshCw, ShieldAlert, Workflow,
  ChevronDown, Info, Wrench,
} from "lucide-react";
import "./EngineeringIntelligence.css";

const API = `${API_BASE_URL}/arena`;

const SAMPLE_DIFF = `diff --git a/app/auth.py b/app/auth.py
--- a/app/auth.py
+++ b/app/auth.py
@@ -10,2 +10,5 @@
+def validate_session(token):
+    return verify_token(token)
+
+def authorize_user(user, resource):
+    return user.has_access(resource)
`;

const SAMPLE_BASELINE = JSON.stringify({
  environment: {
    APP_ENV: "staging",
    DEBUG: "false",
    AUTH_REQUIRED: "true",
  },
  dependencies: {
    fastapi: "0.115.0",
    requests: "2.31.0",
  },
  routes: ["GET /health", "POST /login"],
  services: {
    api: null,
    worker: null,
  },
  exposed_ports: [8000],
}, null, 2);

const SAMPLE_RUNTIME = JSON.stringify({
  environment: {
    APP_ENV: "production",
    DEBUG: "true",
    AUTH_REQUIRED: "true",
  },
  dependencies: {
    fastapi: "0.115.0",
    requests: "2.32.0",
  },
  routes: ["GET /health", "POST /login", "GET /internal/debug"],
  services: {
    api: { status: "running", port: 8000 },
    worker: { status: "running" },
    "debug-console": { status: "running", port: 9229 },
  },
  exposed_ports: [8000, 9229],
}, null, 2);

const SAMPLE_EVENTS = JSON.stringify([
  {
    timestamp: "2026-12-08T09:00:00Z",
    source: "identity",
    event_type: "login_failed",
    severity: "WARNING",
    message: "Authentication failed for user account",
    actor: "user-17",
    resource: "auth-service",
    correlation_id: "trace-100",
  },
  {
    timestamp: "2026-12-08T09:00:08Z",
    source: "identity",
    event_type: "login_failed",
    severity: "WARNING",
    message: "Authentication failed for user account",
    actor: "user-17",
    resource: "auth-service",
    correlation_id: "trace-100",
  },
  {
    timestamp: "2026-12-08T09:01:12Z",
    source: "api",
    event_type: "access_denied",
    severity: "HIGH",
    message: "Access denied for protected resource",
    actor: "user-17",
    resource: "admin-api",
    correlation_id: "trace-100",
  },
], null, 2);

function ResultPill({ value }) {
  const safe = String(value || "UNKNOWN")
    .toLowerCase()
    .replaceAll("_", "-");

  return (
    <span className={`ei-pill ei-${safe}`}>
      {String(value || "UNKNOWN").replaceAll("_", " ")}
    </span>
  );
}

function Metric({ label, value, note, icon: Icon }) {
  return (
    <article className="ei-metric">
      <span><Icon size={16} />{label}</span>
      <strong>{value ?? "—"}</strong>
      <small>{note}</small>
    </article>
  );
}

function parseJson(text, label) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${label} must contain valid JSON.`);
  }
}

/*
 * Runtime drift explanation helpers.
 * These explain the reported difference; they do not infer that
 * an actual attack or compromise has occurred.
 */
function getDriftGuidance(item) {
  const area = String(item.area || "").toLowerCase();
  const change = String(item.change || "").toUpperCase();
  const key = String(item.key || "").toLowerCase();

  if (area.includes("environment") || area.includes("env")) {
    if (key.includes("debug")) {
      return {
        impact:
          "A debug-related environment setting differs from the expected deployment configuration. Debug functionality can expose internal errors, implementation details, or diagnostic interfaces.",
        recommendation:
          "Check the deployment configuration and disable debug mode in production unless there is an explicitly approved operational reason.",
        priority: "Verify the environment and deployment profile.",
      };
    }

    if (change.includes("ADDED")) {
      return {
        impact:
          "A runtime environment variable exists that was not declared in the supplied baseline. It may change application behavior or activate an additional feature.",
        recommendation:
          "Identify which deployment component introduced this variable. Add it to the approved configuration if required, or remove it if unexpected.",
        priority: "Validate the variable's purpose and ownership.",
      };
    }

    if (change.includes("MISSING")) {
      return {
        impact:
          "An expected environment variable was not found in the observed runtime snapshot. The application may use a fallback or behave differently.",
        recommendation:
          "Check deployment secrets, configuration injection, and environment-specific settings. Restore the variable if the application requires it.",
        priority: "Confirm whether the application can safely operate without it.",
      };
    }

    return {
      impact:
        "An environment configuration value differs between the supplied baseline and runtime snapshot.",
      recommendation:
        "Compare the deployment configuration with the approved environment settings and correct unintended differences.",
      priority: "Verify the intended configuration before changing production.",
    };
  }

  if (area.includes("service")) {
    if (change.includes("ADDED")) {
      return {
        impact:
          "An additional service was observed at runtime. It may be an expected worker or a newly introduced component, but an unrecognized service can increase the application's attack surface.",
        recommendation:
          "Identify the service owner, executable or container, network exposure, and deployment source. Keep it only if it is approved and necessary.",
        priority: "Verify service ownership and purpose.",
      };
    }

    if (change.includes("MISSING")) {
      return {
        impact:
          "A service declared in the baseline was not found in the observed runtime snapshot. This may affect application availability or background processing.",
        recommendation:
          "Check container health, orchestration status, startup logs, and service dependencies. Restore the service if it is required.",
        priority: "Validate service health and dependencies.",
      };
    }

    return {
      impact:
        "A service-related difference was detected between the expected and observed snapshots.",
      recommendation:
        "Review the service configuration, runtime status, deployment definition, and ownership.",
      priority: "Confirm the expected service state.",
    };
  }

  if (
    area.includes("port") ||
    key.includes("port") ||
    area.includes("network")
  ) {
    if (change.includes("ADDED")) {
      return {
        impact:
          "An additional network port was observed at runtime. An unintended listening port may expose an internal service to other systems or networks.",
        recommendation:
          "Identify the process listening on this port. Restrict access using the appropriate firewall, security group, or service binding. Remove the exposure if it is not required.",
        priority: "Verify the listener and its network accessibility.",
      };
    }

    if (change.includes("MISSING")) {
      return {
        impact:
          "A port declared in the expected baseline was not observed in the runtime snapshot. A service may be unavailable or configured differently.",
        recommendation:
          "Check service bindings, container port mappings, and network policies.",
        priority: "Confirm whether the missing port is required.",
      };
    }

    return {
      impact:
        "The network exposure differs from the expected deployment configuration.",
      recommendation:
        "Review listening processes and the network access policy.",
        priority: "Validate intended network exposure.",
    };
  }

  if (area.includes("depend")) {
    return {
      impact:
        "A dependency difference was detected. Version changes can affect compatibility, security fixes, and application behavior.",
      recommendation:
        "Review the dependency change against the lockfile and approved package versions. Run relevant tests and vulnerability checks before deployment.",
      priority: "Validate compatibility and security implications.",
    };
  }

  if (area.includes("route")) {
    return {
      impact:
        "An API route difference was detected. An additional or missing route can change the application's externally reachable functionality.",
      recommendation:
        "Verify the route's intended purpose, authentication requirements, authorization checks, and network exposure.",
      priority: "Review route access controls and ownership.",
    };
  }

  return {
    impact:
      "The observed runtime configuration differs from the supplied expected baseline.",
    recommendation:
      "Inspect the affected component, confirm whether the difference is intentional, and update the approved baseline or runtime configuration accordingly.",
    priority: "Validate the change with the responsible service owner.",
  };
}

/*
 * Never render arbitrary raw snapshot values from a saved report.
 * Only known redaction markers are displayed.
 */
function safeRedactedValue(value) {
  if (value === undefined) return "Not included in saved report";
  if (value === null) return "Not declared";

  const text = typeof value === "string"
    ? value
    : JSON.stringify(value);

  if (
    /redacted|hidden|withheld|\*{3,}|<redacted>/i.test(text)
  ) {
    return text;
  }

  return "Withheld for safety";
}

function findReportValue(item, keys) {
  for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(item, key)) {
      return item[key];
    }
  }
  return undefined;
}

function DriftDetails({ item, index }) {
  const guidance = getDriftGuidance(item);

  const expected = findReportValue(item, [
    "expected_value",
    "baseline_value",
    "expected",
    "before",
  ]);

  const observed = findReportValue(item, [
    "observed_value",
    "runtime_value",
    "observed",
    "after",
  ]);

  const changeLabel = String(item.change || "UNKNOWN")
    .replaceAll("_", " ");

  return (
    <details className="ei-drift-item">
      <summary className="ei-drift-summary">
        <span className="ei-drift-area">{item.area || "Unknown area"}</span>

        <span className="ei-drift-key" title={item.key}>
          {item.key || "Unknown item"}
        </span>

        <span className="ei-drift-change">{changeLabel}</span>

        <ResultPill value={item.severity} />

        <ChevronDown className="ei-drift-chevron" size={17} />
      </summary>

      <div className="ei-drift-details">
        <div className="ei-drift-detail-heading">
          <Info size={16} />
          <span>Drift analysis #{index + 1}</span>
        </div>

        <div className="ei-drift-values">
          <div className="ei-drift-value-card">
            <span>EXPECTED BASELINE</span>
            <code>{safeRedactedValue(expected)}</code>
          </div>

          <div className="ei-drift-value-card">
            <span>OBSERVED RUNTIME</span>
            <code>{safeRedactedValue(observed)}</code>
          </div>
        </div>

        <div className="ei-drift-explanation">
          <div className="ei-drift-info-title">
            <Info size={15} />
            <b>What this means</b>
          </div>
          <p>{guidance.impact}</p>
        </div>

        <div className="ei-drift-remediation">
          <div className="ei-drift-info-title">
            <Wrench size={15} />
            <b>Recommended remediation</b>
          </div>
          <p>{guidance.recommendation}</p>
        </div>

        <div className="ei-drift-priority">
          <AlertTriangle size={14} />
          <span>{guidance.priority}</span>
        </div>
      </div>
    </details>
  );
}

export default function EngineeringIntelligence() {
  const token = sessionStorage.getItem("arena.auth.token");

  const headers = useMemo(() => ({
    "Content-Type": "application/json",
    Authorization: `Bearer ${token || ""}`,
  }), [token]);

  const [tab, setTab] = useState("map");
  const [projects, setProjects] = useState([]);
  const [assessmentId, setAssessmentId] = useState("");
  const [projectMap, setProjectMap] = useState(null);

  const [diff, setDiff] = useState("");
  const [pullNumber, setPullNumber] = useState("");
  const [changeReport, setChangeReport] = useState(null);

  const [baseline, setBaseline] = useState(SAMPLE_BASELINE);
  const [runtime, setRuntime] = useState(SAMPLE_RUNTIME);
  const [runtimeReport, setRuntimeReport] = useState(null);

  const [events, setEvents] = useState(SAMPLE_EVENTS);
  const [incidentTitle, setIncidentTitle] = useState(
    "Authentication anomaly review"
  );
  const [incidentReport, setIncidentReport] = useState(null);

  const [history, setHistory] = useState({
    CHANGEVERSE: [],
    RUNTIME_SHADOW: [],
    INCIDENT_REPLAY: [],
  });

  const [busy, setBusy] = useState(false);
  const [loadingProjects, setLoadingProjects] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const request = useCallback(async (url, options = {}) => {
    const response = await fetch(`${API}${url}`, {
      credentials: "include",
      ...options,
      headers: {
        ...headers,
        ...(options.headers || {}),
      },
    });

    const payload = await response.json().catch(() => ({}));

    if (!response.ok) {
      throw new Error(
        payload.detail || `Request failed (${response.status}).`
      );
    }

    return payload;
  }, [headers]);

  const loadProjects = useCallback(async () => {
    setLoadingProjects(true);

    try {
      const data = await request("/engineering-intelligence/projects");
      const list = data.projects || [];

      setProjects(list);

      setAssessmentId(old =>
        old && list.some(item => item.assessment_id === old)
          ? old
          : (list[0]?.assessment_id || "")
      );
    } catch (e) {
      setError(e.message);
    } finally {
      setLoadingProjects(false);
    }
  }, [request]);

  const loadHistory = useCallback(async () => {
    try {
      const [c, r, i] = await Promise.all([
        request("/changeverse/runs"),
        request("/runtime-shadow/runs"),
        request("/incident-replay/runs"),
      ]);

      setHistory({
        CHANGEVERSE: c.runs || [],
        RUNTIME_SHADOW: r.runs || [],
        INCIDENT_REPLAY: i.runs || [],
      });
    } catch {
      // History is supplementary.
    }
  }, [request]);

  useEffect(() => {
    loadProjects();
    loadHistory();
  }, [loadProjects, loadHistory]);

  const selectedProject = projects.find(
    item => item.assessment_id === assessmentId
  );

  const loadMap = async () => {
    if (!assessmentId) return;

    setBusy(true);
    setError("");
    setNotice("");
    setProjectMap(null);

    try {
      const data = await request(
        `/engineering-intelligence/projects/${encodeURIComponent(assessmentId)}/map`
      );

      setProjectMap(data);
      setNotice(
        "Project intelligence map generated from the saved source snapshot."
      );
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const analyzeDiff = async e => {
    e?.preventDefault();

    if (!assessmentId) {
      setError("Select a completed project assessment first.");
      return;
    }

    setBusy(true);
    setError("");
    setNotice("");
    setChangeReport(null);

    try {
      const data = await request("/changeverse/analyze", {
        method: "POST",
        body: JSON.stringify({
          assessment_id: assessmentId,
          diff,
          base_ref: "baseline",
          head_ref: "candidate",
        }),
      });

      setChangeReport(data);
      setNotice("Change impact report saved to workspace history.");
      await loadHistory();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const analyzePullRequest = async e => {
    e.preventDefault();

    if (!/^[1-9]\d{0,9}$/.test(pullNumber)) {
      setError("Enter a valid positive pull request number.");
      return;
    }

    if (!assessmentId) {
      setError("Select a completed GitHub assessment first.");
      return;
    }

    setBusy(true);
    setError("");
    setNotice("");
    setChangeReport(null);

    try {
      const data = await request(
        `/changeverse/github-pr/${encodeURIComponent(assessmentId)}`,
        {
          method: "POST",
          body: JSON.stringify({
            pull_number: Number(pullNumber),
          }),
        }
      );

      setChangeReport(data);
      setNotice(`GitHub pull request #${pullNumber} analyzed and saved.`);
      await loadHistory();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const loadProjectBaseline = async () => {
    if (!assessmentId) return;

    setBusy(true);
    setError("");
    setNotice("");

    try {
      const data = await request(
        `/runtime-shadow/baseline/${encodeURIComponent(assessmentId)}`
      );

      setBaseline(JSON.stringify(data.baseline || {}, null, 2));

      setNotice(
        `Baseline derived from ${data.baseline?.source_files?.length || 0} project configuration file(s). Environment values were not read.`
      );
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const compareRuntime = async e => {
    e.preventDefault();

    setBusy(true);
    setError("");
    setNotice("");
    setRuntimeReport(null);

    try {
      const parsedBaseline = parseJson(
        baseline,
        "Baseline snapshot"
      );

      const parsedRuntime = parseJson(
        runtime,
        "Runtime snapshot"
      );

      if (
        !parsedBaseline ||
        typeof parsedBaseline !== "object" ||
        Array.isArray(parsedBaseline)
      ) {
        throw new Error("Baseline snapshot must be a JSON object.");
      }

      if (
        !parsedRuntime ||
        typeof parsedRuntime !== "object" ||
        Array.isArray(parsedRuntime)
      ) {
        throw new Error("Runtime snapshot must be a JSON object.");
      }

      const data = await request("/runtime-shadow/compare", {
        method: "POST",
        body: JSON.stringify({
          assessment_id: assessmentId,
          baseline: parsedBaseline,
          runtime: parsedRuntime,
        }),
      });

      setRuntimeReport(data);
      setNotice(
        "Runtime drift report saved. Snapshot values were redacted before storage."
      );

      await loadHistory();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const replayIncident = async e => {
    e.preventDefault();

    setBusy(true);
    setError("");
    setNotice("");
    setIncidentReport(null);

    try {
      const parsed = parseJson(events, "Incident events");

      if (!Array.isArray(parsed) || parsed.length === 0) {
        throw new Error(
          "Incident events must be a non-empty JSON array."
        );
      }

      const data = await request("/incident-replay/analyze", {
        method: "POST",
        body: JSON.stringify({
          assessment_id: assessmentId,
          title: incidentTitle,
          events: parsed,
        }),
      });

      setIncidentReport(data);
      setNotice(
        "Incident timeline reconstructed and saved to workspace history."
      );

      await loadHistory();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const exportReport = (name, report) => {
    if (!report) return;

    const blob = new Blob(
      [JSON.stringify(report, null, 2)],
      { type: "application/json" }
    );

    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");

    anchor.href = url;
    anchor.download =
      `arena-${name}-${report.run_id || Date.now()}.json`;

    anchor.click();
    URL.revokeObjectURL(url);
  };

  const openRun = async runId => {
    setBusy(true);
    setError("");
    setNotice("");

    try {
      const data = await request(
        `/engineering-intelligence/runs/${encodeURIComponent(runId)}`
      );

      if (data.run_type === "CHANGEVERSE") {
        setChangeReport(data.report);
        setTab("change");
      } else if (data.run_type === "RUNTIME_SHADOW") {
        setRuntimeReport(data.report);
        setTab("runtime");
      } else if (data.run_type === "INCIDENT_REPLAY") {
        setIncidentReport(data.report);
        setTab("incident");
      } else {
        throw new Error(
          "This saved report type is not supported by the current interface."
        );
      }

      setNotice(`Opened saved report: ${data.title}`);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const nav = [
    ["map", "Project map", Network],
    ["change", "CHANGEVERSE", GitPullRequest],
    ["runtime", "RUNTIME SHADOW", Activity],
    ["incident", "INCIDENT REPLAY", Clock3],
  ];

  return (
    <main className="ei-page">
      <style>{`
        .ei-drift-list {
          display: flex;
          flex-direction: column;
          gap: 10px;
          margin-top: 22px;
        }

        .ei-drift-item {
          border: 1px solid var(--border, rgba(148,163,184,.2));
          border-radius: 12px;
          background: rgba(255,255,255,.025);
          overflow: hidden;
          transition: border-color .2s ease, background .2s ease;
        }

        .ei-drift-item[open] {
          border-color: rgba(100,150,220,.45);
          background: rgba(100,150,220,.035);
        }

        .ei-drift-summary {
          display: grid;
          grid-template-columns: minmax(90px,.7fr) minmax(110px,1fr) minmax(130px,1fr) auto auto;
          align-items: center;
          gap: 14px;
          padding: 16px;
          cursor: pointer;
          list-style: none;
          min-height: 58px;
        }

        .ei-drift-summary::-webkit-details-marker {
          display: none;
        }

        .ei-drift-summary:hover {
          background: rgba(148,163,184,.055);
        }

        .ei-drift-area {
          color: var(--muted, #94a3b8);
          font-size: 12px;
          text-transform: uppercase;
          letter-spacing: .06em;
        }

        .ei-drift-key {
          font-size: 13px;
          font-weight: 700;
          overflow-wrap: anywhere;
        }

        .ei-drift-change {
          font-size: 11px;
          color: var(--muted, #94a3b8);
          text-transform: uppercase;
          letter-spacing: .04em;
        }

        .ei-drift-chevron {
          color: var(--muted, #94a3b8);
          transition: transform .2s ease;
        }

        .ei-drift-item[open] .ei-drift-chevron {
          transform: rotate(180deg);
        }

        .ei-drift-details {
          border-top: 1px solid var(--border, rgba(148,163,184,.18));
          padding: 18px;
          display: flex;
          flex-direction: column;
          gap: 17px;
        }

        .ei-drift-detail-heading,
        .ei-drift-info-title {
          display: flex;
          align-items: center;
          gap: 8px;
          font-size: 13px;
        }

        .ei-drift-detail-heading {
          color: var(--muted, #94a3b8);
          font-weight: 700;
          text-transform: uppercase;
          letter-spacing: .06em;
        }

        .ei-drift-values {
          display: grid;
          grid-template-columns: repeat(2,minmax(0,1fr));
          gap: 12px;
        }

        .ei-drift-value-card {
          min-width: 0;
          padding: 13px;
          border: 1px solid var(--border, rgba(148,163,184,.18));
          border-radius: 9px;
          background: rgba(15,23,42,.18);
        }

        .ei-drift-value-card span {
          display: block;
          margin-bottom: 9px;
          color: var(--muted, #94a3b8);
          font-size: 10px;
          font-weight: 700;
          letter-spacing: .08em;
        }

        .ei-drift-value-card code {
          display: block;
          overflow-wrap: anywhere;
          white-space: pre-wrap;
          font-size: 12px;
        }

        .ei-drift-explanation,
        .ei-drift-remediation {
          padding: 14px;
          border-radius: 9px;
          background: rgba(148,163,184,.055);
        }

        .ei-drift-info-title {
          font-weight: 700;
          margin-bottom: 8px;
        }

        .ei-drift-explanation p,
        .ei-drift-remediation p {
          margin: 0;
          color: var(--muted, #94a3b8);
          font-size: 13px;
          line-height: 1.65;
        }

        .ei-drift-priority {
          display: flex;
          align-items: center;
          gap: 8px;
          color: var(--muted, #94a3b8);
          font-size: 12px;
        }

        @media (max-width: 700px) {
          .ei-drift-summary {
            grid-template-columns: 1fr auto;
            gap: 8px 12px;
          }

          .ei-drift-area,
          .ei-drift-key,
          .ei-drift-change {
            grid-column: 1;
          }

          .ei-drift-summary .ei-pill {
            grid-column: 2;
            grid-row: 1 / span 3;
            justify-self: end;
          }

          .ei-drift-chevron {
            display: none;
          }

          .ei-drift-values {
            grid-template-columns: 1fr;
          }
        }
      `}</style>

      <div className="ei-glow ei-glow-a" />
      <div className="ei-glow ei-glow-b" />

      <header className="ei-header">
        <div>
          <span className="ei-kicker">
            <i /> PROJECT INTELLIGENCE LAYER
          </span>
          <h1>Engineering <em>Intelligence</em></h1>
          <p>
            Understand project structure, evaluate code changes,
            compare runtime snapshots and reconstruct incident timelines.
          </p>
        </div>

        <div className="ei-header-mark">
          <Workflow size={25} />
          <span>ARENA / ENGINEERING</span>
        </div>
      </header>

      <section className="ei-project-bar">
        <div className="ei-project-select">
          <label htmlFor="ei-project">SOURCE PROJECT</label>

          <select
            id="ei-project"
            value={assessmentId}
            onChange={e => {
              setAssessmentId(e.target.value);
              setProjectMap(null);
              setChangeReport(null);
              setRuntimeReport(null);
              setIncidentReport(null);
            }}
            disabled={loadingProjects || !projects.length}
          >
            {projects.length ? (
              projects.map(p => (
                <option
                  key={p.assessment_id}
                  value={p.assessment_id}
                >
                  {p.filename} · {p.assessment_id.slice(0, 8)}
                </option>
              ))
            ) : (
              <option value="">
                {loadingProjects
                  ? "Loading projects…"
                  : "No completed projects available"}
              </option>
            )}
          </select>

          <small>
            {selectedProject
              ? `${selectedProject.files_extracted} files · completed ${
                  selectedProject.completed_at
                    ? new Date(selectedProject.completed_at).toLocaleString()
                    : "date unavailable"
                }`
              : "Complete a Security Command assessment to build a project map."}
          </small>
        </div>

        <button
          className="ei-icon-button"
          onClick={() => {
            loadProjects();
            loadHistory();
          }}
          disabled={loadingProjects}
          title="Refresh projects"
        >
          <RefreshCw size={16} />
        </button>
      </section>

      <nav className="ei-tabs" aria-label="Engineering intelligence tools">
        {nav.map(([id, label, Icon]) => (
          <button
            key={id}
            className={tab === id ? "active" : ""}
            onClick={() => {
              setTab(id);
              setError("");
              setNotice("");
            }}
          >
            <Icon size={16} />
            {label}
          </button>
        ))}
      </nav>

      {error && (
        <div className="ei-alert error" role="alert">
          <AlertTriangle size={17} />
          {error}
        </div>
      )}

      {notice && (
        <div className="ei-alert success" role="status">
          <CheckCircle2 size={17} />
          {notice}
        </div>
      )}

      {!projects.length && !loadingProjects && (
        <div className="ei-empty">
          <Network size={28} />
          <h3>No indexed project yet</h3>
          <p>
            Run a successful Security Command assessment on a ZIP or
            GitHub repository. ARENA will use that saved source snapshot
            as the baseline for these tools.
          </p>
          <button onClick={loadProjects}>
            <RefreshCw size={15} /> Check again
          </button>
        </div>
      )}

      {tab === "map" && (
        <section className="ei-section">
          <div className="ei-section-heading">
            <div>
              <span className="ei-kicker">01 / REPOSITORY UNDERSTANDING</span>
              <h2>Project intelligence map</h2>
              <p>
                Build a bounded static index of source files, imports,
                API routes, symbols and test locations. No uploaded code
                is executed.
              </p>
            </div>

            <button
              className="ei-primary"
              onClick={loadMap}
              disabled={!assessmentId || busy}
            >
              {busy ? "Indexing…" : "Build project map"}
              <ArrowRight size={15} />
            </button>
          </div>

          {projectMap && (
            <>
              <div className="ei-metrics">
                <Metric
                  label="FILES INDEXED"
                  value={projectMap.summary.files_indexed}
                  note="Bounded source scan"
                  icon={Code2}
                />
                <Metric
                  label="IMPORT EDGES"
                  value={projectMap.summary.import_edges_found}
                  note="Detected relationships"
                  icon={Network}
                />
                <Metric
                  label="API ROUTES"
                  value={projectMap.summary.api_routes_found}
                  note="Static route declarations"
                  icon={Activity}
                />
                <Metric
                  label="TEST FILES"
                  value={projectMap.summary.test_files}
                  note="Candidate test locations"
                  icon={CheckCircle2}
                />
              </div>

              <div className="ei-two-col">
                <article className="ei-panel">
                  <h3>Repository structure</h3>
                  <div className="ei-file-list">
                    {projectMap.files.slice(0, 80).map(file => (
                      <div key={file.path}>
                        <Code2 size={14} />
                        <span>{file.path}</span>
                        <small>{file.extension}</small>
                      </div>
                    ))}
                  </div>
                  {projectMap.files.length > 80 && (
                    <small className="ei-footnote">
                      Showing first 80 of {projectMap.files.length} indexed files.
                    </small>
                  )}
                </article>

                <article className="ei-panel">
                  <h3>Detected API routes</h3>
                  {projectMap.routes.length ? (
                    <div className="ei-route-list">
                      {projectMap.routes.slice(0, 60).map((route, i) => (
                        <div
                          key={`${route.file}-${route.method}-${route.path}-${i}`}
                        >
                          <b>{route.method}</b>
                          <code>{route.path}</code>
                          <small>{route.file}</small>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="ei-muted">
                      No route declarations matched the static patterns.
                    </p>
                  )}

                  <h3 className="ei-subheading">Entrypoints</h3>
                  {projectMap.summary.entrypoints.length ? (
                    projectMap.summary.entrypoints.map(v => (
                      <code className="ei-tag" key={v}>{v}</code>
                    ))
                  ) : (
                    <p className="ei-muted">
                      No conventional entrypoint filename detected.
                    </p>
                  )}
                </article>
              </div>

              <p className="ei-footnote">
                Index generated {new Date(projectMap.generated_at).toLocaleString()}.
                Limits: {projectMap.limits.max_files} files and{" "}
                {Math.round(
                  projectMap.limits.max_total_source_bytes / 1024 / 1024
                )} MB of source text. This is static discovery, not a complete
                semantic call graph.
              </p>
            </>
          )}
        </section>
      )}

      {tab === "change" && (
        <section className="ei-section">
          <div className="ei-section-heading">
            <div>
              <span className="ei-kicker">02 / COUNTERFACTUAL ENGINEERING</span>
              <h2>CHANGEVERSE</h2>
              <p>
                Estimate the blast radius of a PR or code diff against
                the selected repository snapshot, then identify focused tests.
              </p>
            </div>
            <ResultPill value="DIFF ANALYSIS" />
          </div>

          <form className="ei-panel ei-form" onSubmit={analyzeDiff}>
            <label>
              Unified diff
              <textarea
                rows={12}
                value={diff}
                onChange={e => setDiff(e.target.value)}
                placeholder={"Paste a Git diff here…\n\nUse GitHub's .diff output or `git diff BASE...HEAD`."}
                spellCheck="false"
              />
            </label>

            <div className="ei-form-actions">
              <button
                type="button"
                className="ei-secondary"
                onClick={() => setDiff(SAMPLE_DIFF)}
              >
                Load sample diff
              </button>

              <button
                className="ei-primary"
                disabled={busy || !assessmentId || !diff.trim()}
              >
                {busy ? "Analyzing…" : "Analyze code changes"}
                <ArrowRight size={15} />
              </button>
            </div>
          </form>

          <form className="ei-panel ei-pr-form" onSubmit={analyzePullRequest}>
            <div>
              <GitPullRequest size={19} />
              <span>
                <b>Analyze a GitHub pull request</b>
                <small>
                  Requires a GitHub-linked assessment and an active
                  GitHub connection.
                </small>
              </span>
            </div>

            <label>
              PR number
              <input
                inputMode="numeric"
                value={pullNumber}
                onChange={e => setPullNumber(e.target.value)}
                placeholder="e.g. 42"
                maxLength={10}
              />
            </label>

            <button
              className="ei-secondary"
              disabled={busy || !assessmentId || !pullNumber.trim()}
            >
              Fetch PR & analyze
            </button>
          </form>

          {changeReport && (
            <article className="ei-panel ei-report">
              <div className="ei-report-head">
                <div>
                  <span className="ei-kicker">CHANGE IMPACT REPORT</span>
                  <h3>
                    {changeReport.pull_request
                      ? `PR #${changeReport.pull_request.number}: ${changeReport.pull_request.title}`
                      : `${changeReport.refs.base} → ${changeReport.refs.candidate}`}
                  </h3>
                </div>

                <div className="ei-report-actions">
                  <ResultPill value={changeReport.summary.risk} />
                  <button
                    className="ei-secondary"
                    onClick={() => exportReport("changeverse", changeReport)}
                  >
                    <Download size={14} /> Export
                  </button>
                </div>
              </div>

              <div className="ei-metrics">
                <Metric
                  label="FILES CHANGED"
                  value={changeReport.summary.files_changed}
                  note={`${changeReport.summary.lines_added} added / ${changeReport.summary.lines_deleted} deleted`}
                  icon={Code2}
                />
                <Metric
                  label="AFFECTED MODULES"
                  value={changeReport.summary.affected_modules}
                  note="Changed files + import dependents"
                  icon={Network}
                />
                <Metric
                  label="SECURITY-SENSITIVE"
                  value={changeReport.summary.security_sensitive_files}
                  note="Pattern-based signal only"
                  icon={ShieldAlert}
                />
                <Metric
                  label="TARGETED TESTS"
                  value={changeReport.targeted_tests.length}
                  note="Candidate test files"
                  icon={CheckCircle2}
                />
              </div>

              <h4>Risk factors</h4>
              {changeReport.risk_factors.length ? (
                <ul>
                  {changeReport.risk_factors.map((v, i) => (
                    <li key={i}>{v}</li>
                  ))}
                </ul>
              ) : (
                <p className="ei-muted">
                  No elevated heuristic risk factors detected.
                </p>
              )}

              <h4>Targeted tests</h4>
              <div className="ei-chips">
                {changeReport.targeted_tests.map(v => (
                  <code key={v}>{v}</code>
                ))}
              </div>

              <p className="ei-footnote">
                {changeReport.interpretation} Confidence: {changeReport.confidence}.
              </p>
            </article>
          )}
        </section>
      )}

      {tab === "runtime" && (
        <section className="ei-section">
          <div className="ei-section-heading">
            <div>
              <span className="ei-kicker">03 / ENVIRONMENT CONSISTENCY</span>
              <h2>RUNTIME SHADOW</h2>
              <p>
                Compare a deployment baseline with a runtime snapshot
                to identify configuration, dependency, route and service drift.
              </p>
            </div>
            <ResultPill value="SNAPSHOT MODE" />
          </div>

          <div className="ei-notice">
            <AlertTriangle size={17} />
            <span>
              <b>Not continuous production monitoring.</b> Derive the
              expected baseline from project manifests, then supply the
              observed runtime snapshot from your deployment pipeline or
              observability system. ARENA compares them and redacts values
              before saving. Null environment values mean “declared key only”.
            </span>
          </div>

          <form className="ei-snapshot-grid" onSubmit={compareRuntime}>
            <label className="ei-panel">
              Expected baseline JSON
              <textarea
                rows={15}
                value={baseline}
                onChange={e => setBaseline(e.target.value)}
                spellCheck="false"
              />
            </label>

            <label className="ei-panel">
              Observed runtime JSON
              <textarea
                rows={15}
                value={runtime}
                onChange={e => setRuntime(e.target.value)}
                spellCheck="false"
              />
            </label>

            <div className="ei-form-actions">
              <button
                type="button"
                className="ei-secondary"
                onClick={loadProjectBaseline}
                disabled={busy || !assessmentId}
              >
                Derive baseline from project
              </button>

              <button
                type="button"
                className="ei-secondary"
                onClick={() => {
                  setBaseline(SAMPLE_BASELINE);
                  setRuntime(SAMPLE_RUNTIME);
                }}
              >
                Load sample snapshots
              </button>

              <button
                className="ei-primary"
                disabled={busy || !assessmentId}
              >
                {busy ? "Comparing…" : "Compare runtime snapshots"}
                <ArrowRight size={15} />
              </button>
            </div>
          </form>

          {runtimeReport && (
            <article className="ei-panel ei-report">
              <div className="ei-report-head">
                <div>
                  <span className="ei-kicker">RUNTIME DRIFT REPORT</span>
                  <h3>Environment comparison</h3>
                </div>

                <div className="ei-report-actions">
                  <ResultPill value={runtimeReport.summary.risk} />
                  <button
                    className="ei-secondary"
                    onClick={() => exportReport("runtime-shadow", runtimeReport)}
                  >
                    <Download size={14} /> Export
                  </button>
                </div>
              </div>

              <div className="ei-metrics">
                <Metric
                  label="DRIFT ITEMS"
                  value={runtimeReport.summary.drift_items}
                  note="Observed differences"
                  icon={Activity}
                />
                <Metric
                  label="HIGH"
                  value={runtimeReport.summary.severity_counts.HIGH}
                  note="Review immediately"
                  icon={ShieldAlert}
                />
                <Metric
                  label="MEDIUM"
                  value={runtimeReport.summary.severity_counts.MEDIUM}
                  note="Validate impact"
                  icon={AlertTriangle}
                />
                <Metric
                  label="LOW"
                  value={runtimeReport.summary.severity_counts.LOW}
                  note="Review changes"
                  icon={CheckCircle2}
                />
              </div>

              <div className="ei-drift-section-heading">
                <div>
                  <h4>Observed differences</h4>
                  <p className="ei-muted">
                    Expand any item to inspect its impact and recommended action.
                  </p>
                </div>
                <span className="ei-drift-count">
                  {runtimeReport.drift?.length || 0} items
                </span>
              </div>

              <div className="ei-drift-list">
                {runtimeReport.drift?.map((item, i) => (
                  <DriftDetails
                    key={`${item.area}-${item.key}-${i}`}
                    item={item}
                    index={i}
                  />
                ))}

                {!runtimeReport.drift?.length && (
                  <p className="ei-muted">
                    No drift detected across the supplied snapshot fields.
                  </p>
                )}
              </div>

              <p className="ei-footnote">
                All snapshot values are redacted.{" "}
                {runtimeReport.interpretation}
              </p>

              <p className="ei-footnote">
                Recommendations are automated guidance based on the reported
                drift category. Validate changes against your deployment
                requirements before applying them.
              </p>
            </article>
          )}
        </section>
      )}

      {tab === "incident" && (
        <section className="ei-section">
          <div className="ei-section-heading">
            <div>
              <span className="ei-kicker">04 / FORENSIC RECONSTRUCTION</span>
              <h2>INCIDENT REPLAY</h2>
              <p>
                Normalize event evidence into a chronological timeline,
                correlation groups and cautious pattern hypotheses.
                Common bearer tokens, JWTs, API keys and password assignments
                are redacted from event text before storage.
              </p>
            </div>
            <ResultPill value="EVIDENCE TIMELINE" />
          </div>

          <form className="ei-panel ei-form" onSubmit={replayIncident}>
            <label>
              Incident title
              <input
                value={incidentTitle}
                onChange={e => setIncidentTitle(e.target.value)}
                maxLength={160}
              />
            </label>

            <label>
              Events JSON
              <textarea
                rows={14}
                value={events}
                onChange={e => setEvents(e.target.value)}
                spellCheck="false"
                placeholder='[{"timestamp":"2026-12-08T09:00:00Z","source":"api","event_type":"access_denied","severity":"HIGH","message":"Access denied"}]'
              />
            </label>

            <div className="ei-form-actions">
              <button
                type="button"
                className="ei-secondary"
                onClick={() => setEvents(SAMPLE_EVENTS)}
              >
                Load sample events
              </button>

              <button
                className="ei-primary"
                disabled={busy || !assessmentId}
              >
                {busy ? "Reconstructing…" : "Replay incident timeline"}
                <ArrowRight size={15} />
              </button>
            </div>
          </form>

          {incidentReport && (
            <article className="ei-panel ei-report">
              <div className="ei-report-head">
                <div>
                  <span className="ei-kicker">INCIDENT RECONSTRUCTION</span>
                  <h3>{incidentReport.title}</h3>
                </div>

                <div className="ei-report-actions">
                  <ResultPill value="TIMELINE BUILT" />
                  <button
                    className="ei-secondary"
                    onClick={() => exportReport("incident-replay", incidentReport)}
                  >
                    <Download size={14} /> Export
                  </button>
                </div>
              </div>

              <div className="ei-metrics">
                <Metric
                  label="EVENTS"
                  value={incidentReport.summary.events}
                  note="Chronologically sorted"
                  icon={Clock3}
                />
                <Metric
                  label="CRITICAL"
                  value={incidentReport.summary.critical}
                  note="Supplied severity"
                  icon={ShieldAlert}
                />
                <Metric
                  label="HIGH"
                  value={incidentReport.summary.high}
                  note="Supplied severity"
                  icon={AlertTriangle}
                />
                <Metric
                  label="CORRELATIONS"
                  value={incidentReport.summary.correlation_groups}
                  note="Shared identifiers"
                  icon={Network}
                />
              </div>

              <h4>Observed patterns (hypotheses)</h4>
              {incidentReport.patterns.length ? (
                incidentReport.patterns.map((pattern, i) => (
                  <div className="ei-pattern" key={i}>
                    <b>{pattern.pattern}</b>
                    <ResultPill value={pattern.confidence} />
                    <p>{pattern.note}</p>
                  </div>
                ))
              ) : (
                <p className="ei-muted">
                  No supported pattern hints matched the supplied events.
                </p>
              )}

              <h4>Event timeline</h4>
              <div className="ei-timeline">
                {incidentReport.timeline.slice(0, 300).map((event, i) => (
                  <div key={`${event.timestamp}-${i}`}>
                    <i />
                    <time>{new Date(event.timestamp).toLocaleString()}</time>
                    <b>{event.event_type}</b>
                    <ResultPill value={event.severity} />
                    <p>{event.message}</p>
                    <small>
                      {event.source} · {event.actor || "unknown actor"} ·{" "}
                      {event.resource || "unknown resource"}
                    </small>
                  </div>
                ))}
              </div>

              <p className="ei-footnote">
                Showing up to 300 of {incidentReport.timeline.length} events.{" "}
                {incidentReport.interpretation}
              </p>
            </article>
          )}
        </section>
      )}

      <section className="ei-history">
        <div>
          <span className="ei-kicker">WORKSPACE ACTIVITY</span>
          <h3>Recent intelligence runs</h3>
        </div>

        <div className="ei-history-grid">
          {Object.entries(history).map(([type, items]) => (
            <article key={type}>
              <div className="ei-history-title">
                <b>{type.replaceAll("_", " ")}</b>
                <strong>{items.length}</strong>
              </div>

              {items.slice(0, 4).map(item => (
                <button
                  type="button"
                  className="ei-history-run"
                  key={item.run_id}
                  onClick={() => openRun(item.run_id)}
                  disabled={busy}
                >
                  <span>{item.title}</span>
                  <small>
                    {item.created_at
                      ? new Date(item.created_at).toLocaleString()
                      : "Saved report"}
                  </small>
                  <ArrowRight size={13} />
                </button>
              ))}

              {!items.length && (
                <small className="ei-history-empty">
                  No saved runs yet
                </small>
              )}
            </article>
          ))}
        </div>
      </section>

      <footer className="ei-footer">
        ARENA / ENGINEERING INTELLIGENCE
        <span>
          Static evidence · Explicit inputs · Workspace-scoped reports
        </span>
      </footer>
    </main>
  );
}
