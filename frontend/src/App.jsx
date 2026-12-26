import { API_BASE_URL } from "./config/api.js";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  ArrowRight,
  Boxes,
  CheckCircle,
  ClipboardCheck,
  FileCode2,
  FileJson2,
  FileBarChart2,
  Gauge,
  Globe2,
  HeartPulse,
  LayoutDashboard,
  Rocket,
  UploadCloud,
  AlertTriangle,
  ArrowUpRight,
  Bot,
  BrainCircuit,
  Check,
  CheckCircle2,
  ChevronRight,
  ChevronDown,
  Circle,
  Info,
  CloudUpload,
  Crosshair,
  Copy,
  Download,
  Search,
  FileArchive,
  History,
  Loader2,
  LockKeyhole,
  Radar,
  RefreshCw,
  RotateCcw,
  ScanSearch,
  SearchCheck,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
  Terminal,
  Workflow,
  Crown,
  Menu,
  X,
  Settings,
  LogOut,
  HardDrive,
  GitBranch,
  Trash2,
  UserRound,
  FolderGit2,
} from "lucide-react";
import GitHubSourcePanel from "./features/github/GitHubSourcePanel";
import UploadExperience, { useWorkspaceUsage } from "./UploadExperience";
import GitHubFixCommitModal from "./features/github/GitHubFixCommitModal";
import ArenaWelcome from "./features/onboarding/ArenaWelcome";
import ReleaseIntelligence from "./ReleaseIntelligence";
import OpenVexManager from "./OpenVexManager";
import DependencyIntelligence from "./DependencyIntelligence";
import TrustCenterManager from "./TrustCenterManager";
import ExecutiveSecurityReport from "./ExecutiveSecurityReport";
import PublicTrustCenter from "./PublicTrustCenter";
import EngineeringIntelligence from "./EngineeringIntelligence";
import ProjectHub from "./ProjectHub";
import ProjectCopilot from "./ProjectCopilot";
import ArenaAIFloat from "./ArenaAIFloat";
import "./App.css";
import "./SecurityObservatory.css";
import "./ArenaLandingPolish.css";
import "./ArenaSettings.css";
import "./ExecutiveReportNav.css";
import "./ArenaExperienceUpgrade.css";
import "./ArenaAIFloat.css";
import "./WorkspaceGuidance.css";

// Vite injects VITE_API_BASE_URL at build time for deployed environments.
const API_URL = API_BASE_URL;
const SECURITY_STATE_KEY = "arena.security.workspace.v1";
const READINESS_STATE_KEY = "arena.readiness.workspace.v1";
const FILE_VAULT_DB = "arena.workspace.files.v1";
const OPTIONAL_MODULES = [
  { id: "executive", label: "Executive Report", description: "Consolidated security and readiness reporting." },
  { id: "release", label: "Release Intelligence", description: "Release risk and delivery insights." },
  { id: "engineering", label: "Engineering Intelligence", description: "Runtime drift and engineering change analysis." },
  { id: "dependency", label: "Dependency Intelligence", description: "Dependency exposure and reachability analysis." },
  { id: "openvex", label: "OpenVEX Management", description: "Vulnerability exploitability statements." },
  { id: "trust", label: "Trust Center", description: "Public trust disclosures and evidence." },
  { id: "projects", label: "Project Hub", description: "Your saved project source registry." },
  { id: "copilot", label: "Project Copilot", description: "Read-only AI engineering assistance." },
];
function moduleVisibilityKey() {
  try { const user = JSON.parse(sessionStorage.getItem("arena.auth.user") || "{}"); return `arena.module.visibility.v1.${user.workspace_id || "default"}`; }
  catch { return "arena.module.visibility.v1.default"; }
}
function readModuleVisibility() {
  try { const saved = JSON.parse(localStorage.getItem(moduleVisibilityKey()) || "{}"); return Object.fromEntries(OPTIONAL_MODULES.map(item => [item.id, saved[item.id] !== false])); }
  catch { return Object.fromEntries(OPTIONAL_MODULES.map(item => [item.id, true])); }
}

function readStoredJson(key, fallback = null) {
  try {
    const value = localStorage.getItem(key);
    return value ? JSON.parse(value) : fallback;
  } catch {
    return fallback;
  }
}

function writeStoredJson(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch (error) {
    console.warn(`ARENA could not persist workspace state (${key}).`, error);
  }
}

async function arenaAuthenticatedFetch(url, options = {}) {
  const headers = new Headers(options.headers || {});
  const token = sessionStorage.getItem("arena.auth.token");
  if (token && !headers.has("Authorization")) headers.set("Authorization", `Bearer ${token}`);
  return fetch(url, { ...options, headers, credentials: "include" });
}

async function pollReadinessJob(assessmentId, onUpdate) {
  let consecutiveErrors = 0;
  while (true) {
    let response;
    let payload;
    try {
      response = await arenaAuthenticatedFetch(`${API_URL}/arena/production-readiness/assessments/${encodeURIComponent(assessmentId)}`);
      payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(payload.detail || `Could not retrieve readiness job (${response.status}).`);
      }
      consecutiveErrors = 0;
    } catch (error) {
      consecutiveErrors += 1;
      if (consecutiveErrors >= 4) {
        throw new Error(`Lost connection to the saved readiness review. Its job ID is preserved; reopen this page to reconnect. ${error.message || ""}`.trim());
      }
      await new Promise((resolve) => setTimeout(resolve, 1200));
      continue;
    }

    if (typeof onUpdate === "function") onUpdate(payload);
    const status = String(payload.status || "").toUpperCase();
    if (status === "COMPLETED") return payload.report || null;
    if (status === "FAILED" || status === "INTERRUPTED") {
      throw new Error(payload.error || (status === "INTERRUPTED"
        ? "The API restarted before this review completed. Your ZIP is preserved; run the review again."
        : "The readiness review failed. Check the API logs and retry."));
    }
    await new Promise((resolve) => setTimeout(resolve, 900));
  }
}

function openFileVault() {
  return new Promise((resolve, reject) => {
    if (!("indexedDB" in window)) {
      reject(new Error("Persistent browser file storage is unavailable."));
      return;
    }
    const request = indexedDB.open(FILE_VAULT_DB, 1);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains("files")) db.createObjectStore("files");
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("Unable to open file storage."));
  });
}

async function saveWorkspaceFile(key, file) {
  if (!file) return;
  const db = await openFileVault();
  await new Promise((resolve, reject) => {
    const transaction = db.transaction("files", "readwrite");
    transaction.objectStore("files").put(file, key);
    transaction.oncomplete = resolve;
    transaction.onerror = () => reject(transaction.error || new Error("Unable to save selected ZIP."));
    transaction.onabort = () => reject(transaction.error || new Error("Saving selected ZIP was interrupted."));
  });
  db.close();
}

async function loadWorkspaceFile(key) {
  try {
    const db = await openFileVault();
    const file = await new Promise((resolve, reject) => {
      const transaction = db.transaction("files", "readonly");
      const request = transaction.objectStore("files").get(key);
      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(request.error);
    });
    db.close();
    return file || null;
  } catch {
    return null;
  }
}

async function removeWorkspaceFile(key) {
  try {
    const db = await openFileVault();
    await new Promise((resolve, reject) => {
      const transaction = db.transaction("files", "readwrite");
      transaction.objectStore("files").delete(key);
      transaction.oncomplete = resolve;
      transaction.onerror = () => reject(transaction.error);
    });
    db.close();
  } catch {
    // Workspace state can still be cleared if browser file storage is unavailable.
  }
}

const pipelineStages = [
  { id: "scanner", label: "Project scan", icon: ScanSearch },
  { id: "understanding", label: "Code analysis", icon: BrainCircuit },
  { id: "prediction", label: "Risk assessment", icon: Radar },
  { id: "supervisor", label: "Test selection", icon: Workflow },
  { id: "attack_planner", label: "Test planning", icon: Target },
  { id: "attacker", label: "Security testing", icon: Crosshair },
  { id: "checker", label: "Independent review", icon: SearchCheck },
  { id: "verification", label: "Evidence verification", icon: ShieldCheck },
  { id: "failure_analysis", label: "Root-cause analysis", icon: Activity },
  { id: "repair", label: "Repair guidance", icon: Sparkles },
  { id: "retest", label: "Final recheck", icon: RotateCcw },
];

const stageNames = Object.fromEntries(
  pipelineStages.map((stage) => [stage.id, stage.label])
);

function humanize(value) {
  if (value === null || value === undefined || value === "") return "Unknown";
  return String(value)
    .replace(/_/g, " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function friendlyStage(value) {
  return stageNames[value] || humanize(value);
}

function friendlyMessage(value) {
  if (!value) return "Waiting for an update.";

  const replacements = [
    [/backend event stream/gi, "assessment updates"],
    [/backend results/gi, "assessment results"],
    [/backend processing/gi, "project analysis"],
    [/backend/gi, "assessment system"],
    [/source_references/gi, "supporting code evidence"],
    [/safe.stop/gi, "safety stop"],
    [/payload/gi, "event details"],
    [/checker agent/gi, "independent review"],
    [/attack planner/gi, "security test planner"],
    [/attacker agent/gi, "security testing"],
    [/scanner agent/gi, "project scanner"],
    [/understanding agent/gi, "code analysis"],
    [/prediction agent/gi, "risk assessment"],
    [/failure analysis agent/gi, "root-cause analysis"],
    [/repair agent/gi, "repair guidance"],
    [/retest agent/gi, "final recheck"],
  ];

  return replacements.reduce(
    (message, [pattern, replacement]) =>
      message.replace(pattern, replacement),
    String(value)
  );
}

function formatStatus(value) {
  const status = String(value || "UNKNOWN").toUpperCase();

  const labels = {
    UNKNOWN: "Awaiting result",
    NOT_RETURNED: "Not reported",
    WAITING: "Waiting",
    RUNNING: "In progress",
    CANCEL_REQUESTED: "Stopping",
    CANCELLED: "Cancelled",
    INTERRUPTED: "Interrupted — retry available",
    RETRYING: "Retrying",
    COMPLETED: "Completed",
    PASS: "Passed",
    FAIL: "Failed",
    FAILED: "Failed",
    ERROR: "Error",
    SAFE_STOP: "Safely paused",
    BYPASSED: "Skipped by design",
    SKIPPED: "Skipped",
    NOT_REQUIRED: "Not required",
    REJECTED: "Rejected",
    ROBUST: "No weakness demonstrated",
    REPAIR_SUCCESSFUL: "Repair-related outcome reported",
    SIMULATED_RETEST_PASS: "Simulated recheck passed",
    SIMULATED_REPAIR_SCENARIO_PASS: "Simulated repair scenario passed",
    WEAKNESS_REMAINS: "Weakness remains",
    UNVERIFIED: "Unverified",
    NO_WEAKNESS_DEMONSTRATED: "No weakness demonstrated",
    CONNECTED: "Connected",
    DISCONNECTED: "Disconnected",
    RECONNECTING: "Reconnecting",
  };

  return labels[status] || humanize(status);
}

function statusClass(value) {
  const status = String(value || "").toUpperCase();

  if (["COMPLETED", "PASS", "ROBUST"].includes(status)) return "passed";
  if (["FAILED", "FAIL", "ERROR", "SAFE_STOP", "WEAKNESS_REMAINS", "CANCELLED", "INTERRUPTED"].includes(status))
    return "failed";

  return "unknown";
}

function isSuccessfulStage(value) {
  return ["COMPLETED", "PASS", "BYPASSED", "SKIPPED", "NOT_REQUIRED"].includes(
    String(value || "").toUpperCase()
  );
}

function isTerminalStatus(value) {
  return [
    "COMPLETED",
    "FAILED",
    "CANCELLED",
    "INTERRUPTED",
    "SAFE_STOP",
    "ROBUST",
    "REPAIR_SUCCESSFUL",
    "SIMULATED_RETEST_PASS",
    "SIMULATED_REPAIR_SCENARIO_PASS",
    "WEAKNESS_REMAINS",
    "UNVERIFIED",
    "NO_WEAKNESS_DEMONSTRATED",
  ].includes(String(value || "").toUpperCase());
}

async function apiRequest(path, options = {}) {
  let response;

  // Every protected ARENA API request must carry the active workspace token.
  // Keep caller-provided headers and avoid setting Content-Type for FormData.
  const headers = new Headers(options.headers || {});
  const token = sessionStorage.getItem("arena.auth.token");
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  try {
    response = await fetch(`${API_URL}${path}`, { ...options, headers });
  } catch {
    throw new Error(
      "Cannot connect to ARENA. Check that the local assessment service is running."
    );
  }

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const detail = data?.detail;
    throw new Error(
      typeof detail === "string"
        ? friendlyMessage(detail)
        : detail
          ? friendlyMessage(JSON.stringify(detail))
          : `Request failed (${response.status})`
    );
  }

  return data;
}

function parsePossibleJson(value) {
  if (typeof value !== "string") return value;

  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

function normalizeAssessmentResponse(data) {
  const root = parsePossibleJson(data) || {};
  const assessment = root.assessment || root.record || root;

  const candidates = [
    root.arena,
    root.result,
    root.arena_result,
    root.result_json,
    root.result_data,
    assessment?.arena,
    assessment?.result,
    assessment?.arena_result,
    assessment?.result_json,
    assessment?.result_data,
  ].map(parsePossibleJson);

  const arena = candidates.find(
    (candidate) =>
      candidate &&
      typeof candidate === "object" &&
      !Array.isArray(candidate) &&
      (candidate.stages ||
        candidate.project_path ||
        candidate.assessment_scope)
  );

  return {
    ...root,
    assessment,
    arena: arena || root.arena || {},
    assessment_id: root.assessment_id || assessment?.assessment_id || root.id || null,
    status: root.status || assessment?.status || "UNKNOWN",
    project: root.project || {},
  };
}

function normalizeStageId(value) {
  if (!value) return null;

  const normalized = String(value)
    .trim()
    .toLowerCase()
    .replace(/[ -]+/g, "_");

  return pipelineStages.some((stage) => stage.id === normalized)
    ? normalized
    : null;
}

function SecurityCommandCenter({ onOpenReadiness }) {
  const workspaceUsage = useWorkspaceUsage();
  const [uploadNotice, setUploadNotice] = useState(null);
  const fileInputRef = useRef(null);
  const eventSourceRef = useRef(null);
  const activeAssessmentRef = useRef(null);
  const latestEventIdRef = useRef(0);
  const hydratedRef = useRef(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isLoadingAssessment, setIsLoadingAssessment] = useState(false);
  const [liveAssessment, setLiveAssessment] = useState(false);
  const [showAssessmentProgress, setShowAssessmentProgress] = useState(true);
  const [isCancellingAssessment, setIsCancellingAssessment] = useState(false);
  const [result, setResult] = useState(() => readStoredJson(SECURITY_STATE_KEY, {})?.result || null);
  const [error, setError] = useState("");
  const [liveStages, setLiveStages] = useState(() => readStoredJson(SECURITY_STATE_KEY, {})?.liveStages || {});
  const [events, setEvents] = useState(() => readStoredJson(SECURITY_STATE_KEY, {})?.events || []);
  const [connectionStatus, setConnectionStatus] = useState("disconnected");
  const [history, setHistory] = useState([]);
  const [historyError, setHistoryError] = useState("");
  const [historyLoading, setHistoryLoading] = useState(true);

  const closeEventStream = useCallback(() => {
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }

    activeAssessmentRef.current = null;
    setConnectionStatus("disconnected");
  }, []);

  const loadHistory = useCallback(async () => {
    setHistoryLoading(true);
    setHistoryError("");

    try {
      const data = await apiRequest("/arena/assessments?limit=25");
      setHistory(Array.isArray(data?.assessments) ? data.assessments : []);
    } catch (err) {
      setHistoryError(err.message || "Unable to load assessment history.");
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    const restoreWorkspace = async () => {
      const saved = readStoredJson(SECURITY_STATE_KEY, {}) || {};
      setSelectedFile(await loadWorkspaceFile("security-selected-zip"));
      if (cancelled) return;
      setResult(saved.result || null);
      setLiveStages(saved.liveStages || {});
      setEvents(saved.events || []);
      latestEventIdRef.current = Number(saved.latestEventId || 0);
      hydratedRef.current = true;

      if (saved.activeAssessmentId) {
        try {
          const data = await apiRequest(`/arena/assessments/${encodeURIComponent(saved.activeAssessmentId)}`);
          if (cancelled) return;
          const normalized = normalizeAssessmentResponse(data);
          setResult(normalized);
          const status = String(normalized.assessment?.status || normalized.status || "").toUpperCase();
          if (!isTerminalStatus(status)) {
            setLiveAssessment(true);
            setShowAssessmentProgress(true);
            startEventStream(saved.activeAssessmentId);
          } else {
            setLiveAssessment(false);
          }
        } catch (restoreError) {
          if (!cancelled) setError(`Could not reconnect to the saved assessment: ${restoreError.message || "API unavailable"}`);
        }
      }
    };

    loadHistory();
    restoreWorkspace();
    return () => {
      cancelled = true;
      eventSourceRef.current?.close();
      eventSourceRef.current = null;
    };
  }, [loadHistory]);

  useEffect(() => {
    if (!hydratedRef.current) return;
    const saved = readStoredJson(SECURITY_STATE_KEY, {}) || {};
    writeStoredJson(SECURITY_STATE_KEY, {
      ...saved,
      result,
      liveStages,
      events: events.slice(-100),
      latestEventId: latestEventIdRef.current,
      activeAssessmentId: saved.activeAssessmentId || result?.assessment_id || result?.assessment?.assessment_id || null,
      liveAssessment,
    });
  }, [result, liveStages, events, liveAssessment]);

  const handleFile = useCallback((file) => {
    setError("");
    if (!file) return;

    if (!file.name.toLowerCase().endsWith(".zip")) {
      setSelectedFile(null);
      setError("Please choose a project ZIP archive.");
      return;
    }

    setSelectedFile(file);
    saveWorkspaceFile("security-selected-zip", file).catch((storageError) => {
      console.warn("Could not persist selected security ZIP.", storageError);
    });
    writeStoredJson(SECURITY_STATE_KEY, {
      ...(readStoredJson(SECURITY_STATE_KEY, {}) || {}),
      activeAssessmentId: null,
      liveAssessment: false,
      result: null,
      liveStages: {},
      events: [],
      latestEventId: 0,
    });
    setLiveAssessment(false);
    setResult(null);
    setLiveStages({});
    setEvents([]);
  }, []);

  const handleDrop = (event) => {
    event.preventDefault();
    setIsDragging(false);
    handleFile(event.dataTransfer.files?.[0]);
  };

  const handleBrowse = (event) => {
    handleFile(event.target.files?.[0]);
    event.target.value = "";
  };

  const removeFile = () => {
    setSelectedFile(null);
    removeWorkspaceFile("security-selected-zip");
    setError("");
  };

  const refreshAssessment = useCallback(
    async (assessmentId, showFinalResult = true) => {
      try {
        const data = await apiRequest(
          `/arena/assessments/${encodeURIComponent(assessmentId)}`
        );
        const normalized = normalizeAssessmentResponse(data);

        if (normalized.arena?.stages) {
          setLiveStages((previous) => ({
            ...previous,
            ...Object.fromEntries(
              Object.entries(normalized.arena.stages).map(([id, stage]) => [
                id,
                {
                  status: stage?.status || "COMPLETED",
                  message:
                    stage?.reason ||
                    stage?.error ||
                    `${friendlyStage(id)} result loaded.`,
                  details: stage,
                  timestamp: new Date().toISOString(),
                },
              ])
            ),
          }));
        }

        if (showFinalResult) setResult(normalized);
        await loadHistory();
        return normalized;
      } catch (err) {
        setError(err.message || "Unable to refresh assessment.");
        return null;
      }
    },
    [loadHistory]
  );

  function startEventStream(assessmentId) {
    closeEventStream();

    activeAssessmentRef.current = assessmentId;
    writeStoredJson(SECURITY_STATE_KEY, {
      ...(readStoredJson(SECURITY_STATE_KEY, {}) || {}),
      activeAssessmentId: assessmentId,
    });
    setConnectionStatus("connecting");

    const source = new EventSource(
      `${API_URL}/arena/assessments/${encodeURIComponent(
        assessmentId
      )}/events?after_event_id=${latestEventIdRef.current}&access_token=${encodeURIComponent(sessionStorage.getItem("arena.auth.token") || "")}`
    );

    eventSourceRef.current = source;

    source.onopen = () => {
      if (activeAssessmentRef.current === assessmentId) {
        setConnectionStatus("connected");
      }
    };

    const handleIncomingEvent = (event) => {
      if (activeAssessmentRef.current !== assessmentId) return;

      let payload;
      try {
        payload = JSON.parse(event.data);
      } catch {
        return;
      }

      const eventId = Number(payload.event_id || event.lastEventId || 0);
      if (eventId > latestEventIdRef.current) {
        latestEventIdRef.current = eventId;
      }

      const stageId = normalizeStageId(
        payload.stage || payload.details?.stage || payload.details?.stage_id
      );
      const eventStatus = String(payload.status || "UNKNOWN").toUpperCase();

      const entry = {
        eventId,
        eventType: payload.event_type || "stage",
        stage: stageId,
        status: eventStatus,
        message: friendlyMessage(payload.message || "Assessment update received."),
        details: payload.details || {},
        timestamp: payload.timestamp || new Date().toISOString(),
      };

      setEvents((previous) => [...previous, entry].slice(-100));

      if (stageId) {
        setLiveStages((previous) => ({
          ...previous,
          [stageId]: {
            status: eventStatus,
            message: entry.message,
            details: entry.details,
            timestamp: entry.timestamp,
            eventId,
          },
        }));
      }

      if (
        payload.event_type === "assessment" &&
        isTerminalStatus(eventStatus)
      ) {
        source.close();

        if (eventSourceRef.current === source) {
          eventSourceRef.current = null;
        }

        activeAssessmentRef.current = null;
        setConnectionStatus("disconnected");
        setLiveAssessment(false);
        setIsCancellingAssessment(false);
        setShowAssessmentProgress(true);

        refreshAssessment(assessmentId, true);
      }
    };

    source.addEventListener("stage", handleIncomingEvent);
    source.addEventListener("assessment", handleIncomingEvent);
    source.addEventListener("message", handleIncomingEvent);

    source.addEventListener("stream_error", (event) => {
      if (activeAssessmentRef.current !== assessmentId) return;

      let message = "Live updates encountered a connection issue.";
      try {
        const payload = JSON.parse(event.data);
        message = friendlyMessage(payload.message || message);
      } catch {
        // Keep the readable fallback.
      }

      setEvents((previous) =>
        [...previous, {
          eventType: "stream_error",
          status: "ERROR",
          message,
          timestamp: new Date().toISOString(),
        }].slice(-100)
      );
    });

    source.onerror = () => {
      if (activeAssessmentRef.current !== assessmentId) return;
      setConnectionStatus("reconnecting");
    };
  }

  const analyzeProject = async () => {
    if (!selectedFile) {
      setError("Choose a project ZIP before starting the assessment.");
      return;
    }
    if (
      !workspaceUsage.loading &&
      selectedFile.size > workspaceUsage.remainingBytes
    ) {
      setError("This ZIP is larger than your remaining workspace storage. Free space or choose a smaller archive.");
      return;
    }

    closeEventStream();
    setIsAnalyzing(true);
    setError("");
    setResult(null);
    setLiveStages({});
    setEvents([]);
    latestEventIdRef.current = 0;

    try {
      const formData = new FormData();
      formData.append("file", selectedFile);

      const data = await apiRequest("/arena/upload", {
        method: "POST",
        body: formData,
      });

      if (!data?.assessment_id) {
        throw new Error("The assessment did not return a record ID.");
      }

      setUploadNotice({
        sourceType: "zip",
        message: `${selectedFile.name} · ${formatFileSize(selectedFile.size)} · assessment started.`,
      });
      void workspaceUsage.refresh();

      const initialResult = {
        ...data,
        assessment: data,
        project: data.project || {},
        arena: {},
      };
      setResult(initialResult);
      writeStoredJson(SECURITY_STATE_KEY, {
        ...(readStoredJson(SECURITY_STATE_KEY, {}) || {}),
        result: initialResult,
        activeAssessmentId: data.assessment_id,
        liveAssessment: true,
        liveStages: {},
        events: [],
        latestEventId: 0,
      });

      setLiveAssessment(true);
      setShowAssessmentProgress(true);
      await loadHistory();
      startEventStream(data.assessment_id);
    } catch (err) {
      setError(err.message || "Unable to start this assessment.");
      setLiveAssessment(false);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const openAssessment = async (assessmentId, sourceMetadata = null) => {
    if (!assessmentId) return;

    closeEventStream();
    writeStoredJson(SECURITY_STATE_KEY, {
      ...(readStoredJson(SECURITY_STATE_KEY, {}) || {}),
      activeAssessmentId: assessmentId,
    });
    setIsLoadingAssessment(true);
    setError("");
    setResult(null);
    setLiveStages({});
    setEvents([]);

    try {
      const data = await apiRequest(
        `/arena/assessments/${encodeURIComponent(assessmentId)}`
      );

      const normalized = normalizeAssessmentResponse(data);
      const savedSource = (readStoredJson(SECURITY_STATE_KEY, {}) || {}).githubSource;
      const sourceForThisAssessment = sourceMetadata || (
        savedSource?.assessment_id === assessmentId ? savedSource : null
      );
      const assessmentResult = sourceForThisAssessment
        ? { ...normalized, source_metadata: sourceForThisAssessment }
        : normalized;
      setResult(assessmentResult);

      const recordStatus = String(
        normalized.assessment?.status || normalized.status || ""
      ).toUpperCase();

      if (!isTerminalStatus(recordStatus)) {
        setLiveAssessment(true);
        setShowAssessmentProgress(true);
        startEventStream(assessmentId);
      } else {
        setLiveAssessment(false);
        setShowAssessmentProgress(true);
      }
    } catch (err) {
      setLiveAssessment(false);
      setShowAssessmentProgress(false);
      setError(err.message || "Unable to load this assessment.");
    } finally {
      setIsLoadingAssessment(false);
    }
  };

  const handleGitHubAssessmentStarted = async (payload, source) => {
    const assessmentId = payload?.assessment_id;
    if (!assessmentId) {
      throw new Error("GitHub accepted no assessment ID. Check assessment history before trying again.");
    }

    const githubSource = {
      ...(source || {}),
      assessment_id: assessmentId,
      started_at: new Date().toISOString(),
    };
    writeStoredJson(SECURITY_STATE_KEY, {
      ...(readStoredJson(SECURITY_STATE_KEY, {}) || {}),
      activeAssessmentId: assessmentId,
      githubSource,
    });
    setUploadNotice({
      sourceType: "github",
      message: `${source?.full_name || source?.repo || "Repository"} · pinned commit ${String(source?.commit_sha || "").slice(0, 12)}.`,
    });
    void workspaceUsage.refresh();

    await loadHistory();
    await openAssessment(assessmentId, githubSource);
  };

  const resetWorkspace = () => {
    closeEventStream();
    localStorage.removeItem(SECURITY_STATE_KEY);
    removeWorkspaceFile("security-selected-zip");
    hydratedRef.current = true;
    setSelectedFile(null);
    setResult(null);
    setError("");
    setLiveAssessment(false);
    setShowAssessmentProgress(true);
    setIsCancellingAssessment(false);
    setLiveStages({});
    setEvents([]);
    latestEventIdRef.current = 0;
  };

  const stopAssessment = async () => {
    const assessmentId = result?.assessment_id || result?.assessment?.assessment_id;
    if (!assessmentId || isCancellingAssessment) return;
    const confirmed = window.confirm("Stop this assessment? Completed stage evidence will be retained, but unfinished stages will not run.");
    if (!confirmed) return;
    setIsCancellingAssessment(true);
    setError("");
    try {
      const response = await apiRequest(`/arena/assessments/${encodeURIComponent(assessmentId)}/cancel`, { method: "POST" });
      if (response.status === "CANCELLED") {
        setLiveAssessment(false);
        setShowAssessmentProgress(true);
        closeEventStream();
        await refreshAssessment(assessmentId, true);
        await loadHistory();
      } else if (response.status === "CANCEL_REQUESTED") {
        setEvents((previous) => [...previous, {
          eventType: "assessment",
          status: "CANCEL_REQUESTED",
          message: "Stop requested. Waiting for the current safe checkpoint…",
          timestamp: new Date().toISOString(),
        }].slice(-100));
      } else {
        setLiveAssessment(false);
        setIsCancellingAssessment(false);
        await refreshAssessment(assessmentId, true);
        setError(response.message || "This assessment is no longer running.");
      }
    } catch (err) {
      setError(err.message || "Could not request assessment cancellation.");
      setIsCancellingAssessment(false);
    }
  };

  const returnToDashboard = () => {
    setShowAssessmentProgress(false);
    setIsLoadingAssessment(false);
  };

  const resumeAssessmentView = () => setShowAssessmentProgress(true);

  const busy = isAnalyzing || isLoadingAssessment || (liveAssessment && showAssessmentProgress);

  return (
    <div className="app-shell">
      {uploadNotice && (
        <UploadExperience
          mode="toast"
          sourceType={uploadNotice.sourceType}
          successMessage={uploadNotice.message}
          onClose={() => setUploadNotice(null)}
        />
      )}
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark"><ShieldCheck size={19} /></div>
          <div className="brand-copy">
            <div className="brand-name">ARENA</div>
            <div className="brand-subtitle">
              Autonomous Red-Team Evolution &amp; Robustness Engine
            </div>
          </div>
        </div>

        <div className="topbar-right">
          <div className="execution-label">
            <span className="execution-pulse" />
            SECURITY INTELLIGENCE
          </div>
          <div className="topbar-status">
            <span className="status-dot" />
            Workspace ready
          </div>
        </div>
      </header>

      <main className="main-content">
        {busy ? (
          <LiveExecution
            fileName={
              isLoadingAssessment
                ? "Loading saved assessment"
                : selectedFile?.name ||
                  result?.project?.filename ||
                  result?.assessment?.filename ||
                  "Project assessment"
            }
            loadingAssessment={isLoadingAssessment}
            stages={liveStages}
            events={events}
            connectionStatus={connectionStatus}
            assessmentId={result?.assessment_id || result?.assessment?.assessment_id}
            onStopAssessment={stopAssessment}
            isCancellingAssessment={isCancellingAssessment}
            onReturnToDashboard={liveAssessment ? returnToDashboard : null}
          />
        ) : result && !(liveAssessment && !showAssessmentProgress) ? (
          <ResultsView result={result} onReset={resetWorkspace} onOpenReadiness={onOpenReadiness} />
        ) : (
          <Landing
            fileInputRef={fileInputRef}
            activeAssessment={liveAssessment ? result : null}
            onResumeAssessment={resumeAssessmentView}
            selectedFile={selectedFile}
            isDragging={isDragging}
            error={error}
            setIsDragging={setIsDragging}
            handleDrop={handleDrop}
            handleBrowse={handleBrowse}
            removeFile={removeFile}
            analyzeProject={analyzeProject}
            history={history}
            historyLoading={historyLoading}
            historyError={historyError}
            refreshHistory={loadHistory}
            openAssessment={openAssessment}
            onGitHubAssessmentStarted={handleGitHubAssessmentStarted}
            workspaceUsage={workspaceUsage}
          />
        )}
      </main>

      {error && !busy && (
        <div className="global-error">
          <ShieldAlert size={16} />{error}
        </div>
      )}

      <footer className="footer">
        <span>ARENA v1.2</span>
        <span>Evidence-led software security assessment</span>
      </footer>
    </div>
  );
}

function Landing({
  fileInputRef,
  selectedFile,
  isDragging,
  error,
  setIsDragging,
  handleDrop,
  handleBrowse,
  removeFile,
  analyzeProject,
  history,
  historyLoading,
  historyError,
  refreshHistory,
  openAssessment,
  onGitHubAssessmentStarted,
  activeAssessment,
  onResumeAssessment,
  workspaceUsage,
}) {
  const uploadExceedsQuota = Boolean(
    selectedFile &&
    workspaceUsage &&
    !workspaceUsage.loading &&
    selectedFile.size > workspaceUsage.remainingBytes
  );
  return (
    <>
      {activeAssessment && (
        <div className="active-assessment-banner">
          <div className="active-assessment-indicator"><span /> ASSESSMENT RUNNING IN BACKGROUND</div>
          <div className="active-assessment-copy">
            <strong>{activeAssessment.project?.filename || activeAssessment.assessment?.filename || "Your project assessment"}</strong>
            <span>You can use the dashboard while ARENA continues processing.</span>
          </div>
          <button onClick={onResumeAssessment}><Activity size={15}/> View live progress <ArrowRight size={15}/></button>
        </div>
      )}

    <section className="landing">
      <div className="landing-grid" />

      <div className="hero">
          <div className="hero-status">
          <span className="hero-status-dot" />
          THREAT OBSERVATORY <span className="hero-status-divider">/</span> SECURITY ASSESSMENT
        </div>

        <div className="eyebrow">
          <Sparkles size={14} />
          Find risks. Verify evidence. Strengthen your code.
        </div>

        <h1>
          Challenge what
          <br />
          <span>your code hides.</span>
        </h1>

        <p className="hero-description">
          ARENA examines your project, identifies potential security weaknesses,
          puts test hypotheses through independent review, and reports what the
          available evidence actually supports.
        </p>

        <div className="hero-principles">
          <span><ScanSearch size={13} /> Examine</span>
          <span className="principle-arrow">→</span>
          <span><Crosshair size={13} /> Challenge</span>
          <span className="principle-arrow">→</span>
          <span><ShieldCheck size={13} /> Verify</span>
        </div>
        <div className="threat-observatory-art" aria-hidden="true">
          <div className="threat-radar-grid" />
          <div className="threat-radar-ring threat-ring-one" />
          <div className="threat-radar-ring threat-ring-two" />
          <div className="threat-radar-ring threat-ring-three" />
          <div className="threat-radar-sweep" />
          <div className="threat-radar-core"><ShieldCheck size={27} /></div>
          <span className="threat-radar-node threat-node-one"><span /></span>
          <span className="threat-radar-node threat-node-two"><span /></span>
          <span className="threat-radar-node threat-node-three"><span /></span>
          <div className="threat-radar-caption"><span>OBSERVATION FIELD</span><strong>Evidence-led analysis</strong></div>
        </div>
      </div>

      <div
        className={`upload-card ${isDragging ? "upload-card-dragging" : ""}`}
        onDragOver={(event) => {
          event.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={(event) => {
          if (!event.currentTarget.contains(event.relatedTarget)) {
            setIsDragging(false);
          }
        }}
        onDrop={handleDrop}
        onClick={() => fileInputRef.current?.click()}
      >
        <input
          ref={fileInputRef}
          type="file"
          accept=".zip,application/zip,application/x-zip-compressed"
          onChange={handleBrowse}
          hidden
        />

        <div className="upload-glow" />
        <div className="upload-orbit">
          <div className="upload-orbit-ring" />
          <div className="upload-icon"><CloudUpload size={25} /></div>
        </div>

        <div className="upload-title">Bring your project into ARENA</div>
        <div className="upload-description">
          Drop a ZIP archive here, or click to browse
        </div>

        <div className="upload-meta">
          <span>PROJECT ZIP</span><i />
          <span>CONTROLLED ANALYSIS</span><i />
          <span>EVIDENCE-LED RESULTS</span>
        </div>
      </div>

      {selectedFile && (
        <div className="selected-file">
          <div className="selected-file-left">
            <div className="file-icon"><FileArchive size={18} /></div>
            <div className="selected-file-details">
              <div className="file-name" title={selectedFile.name}>
                {selectedFile.name}
              </div>
              <div className="file-size">
                {formatFileSize(selectedFile.size)}
                <span>Ready to assess</span>
              </div>
            </div>
          </div>
          <button
            type="button"
            className="icon-button"
            aria-label="Remove selected file"
            onClick={(event) => {
              event.stopPropagation();
              removeFile();
            }}
          >
            <X size={17} />
          </button>
        </div>
      )}

      {selectedFile && workspaceUsage && (
        <UploadExperience
          usage={workspaceUsage}
          sizeBytes={selectedFile.size}
          sourceType="zip"
          sourceName={selectedFile.name}
        />
      )}

      {error && (
        <div className="error-banner">
          <ShieldAlert size={18} /><span>{error}</span>
        </div>
      )}

      <button
        type="button"
        className="primary-button"
        disabled={!selectedFile || uploadExceedsQuota}
        onClick={(event) => {
          event.stopPropagation();
          analyzeProject();
        }}
      >
        <span>{uploadExceedsQuota ? "Storage limit exceeded" : "Start security assessment"}</span>
        <ArrowUpRight size={18} />
      </button>

      <div className="landing-note">
        <LockKeyhole size={13} />
        Only submit projects you own or are authorized to assess.
      </div>

      <GitHubSourcePanel
        center="security"
        onAssessmentStarted={onGitHubAssessmentStarted}
        workspaceUsage={workspaceUsage}
      />

      <section className="result-card history-card" style={{ marginTop: 34, textAlign: "left" }}>
        <div className="control-room-header">
          <div>
            <div className="card-eyebrow">YOUR SAVED RUNS</div>
            <h3>
              <History size={18} style={{ verticalAlign: "middle", marginRight: 8 }} />
              Assessment history
            </h3>
          </div>
          <button
            type="button"
            className="secondary-button"
            onClick={refreshHistory}
            disabled={historyLoading}
          >
            <RefreshCw size={14} className={historyLoading ? "spin" : ""} />
            Refresh
          </button>
        </div>

        {historyLoading ? (
          <div className="empty-state">Loading saved assessments…</div>
        ) : historyError ? (
          <div className="error-banner">
            <ShieldAlert size={17} /><span>{historyError}</span>
          </div>
        ) : history.length === 0 ? (
          <div className="empty-state">
            Your saved assessments will appear here after your first run.
          </div>
        ) : (
          <div className="risk-list">
            {history.map((item) => (
              <button
                type="button"
                className="risk-row history-row"
                key={item.assessment_id}
                onClick={() => openAssessment(item.assessment_id)}
                title="Open this saved assessment"
              >
                <div className="risk-rank"><History size={15} /></div>
                <div className="risk-main">
                  <div className="risk-name" title={item.filename || ""}>
                    {item.filename || "Unnamed project"}
                  </div>
                  <div className="file-size">
                    {formatDate(item.created_at)} · {item.files_extracted ?? 0} files
                  </div>
                  <div className="file-size history-id">
                    Record: {item.assessment_id || "Unavailable"}
                  </div>
                </div>
                <div className="risk-value history-status">
                  {formatStatus(item.result_status || item.status)}
                </div>
                <ChevronRight size={16} />
              </button>
            ))}
          </div>
        )}
      </section>
    </section>
    </>
  );
}

function LiveExecution({
  fileName,
  loadingAssessment,
  stages,
  events,
  connectionStatus,
  assessmentId,
  onStopAssessment,
  isCancellingAssessment,
  onReturnToDashboard,
}) {
  const completedCount = pipelineStages.filter((stage) =>
    isSuccessfulStage(stages[stage.id]?.status)
  ).length;

  const latestEvent = events[events.length - 1];
  const runningStage = pipelineStages.find((stage) =>
    ["RUNNING", "RETRYING"].includes(
      String(stages[stage.id]?.status || "").toUpperCase()
    )
  );

  const progress = Math.round((completedCount / pipelineStages.length) * 100);

  return (
    <section className="live-screen">
      <div className="live-header">
        <div>
          <div className="eyebrow">
            <span className="live-eyebrow-dot" />
            {loadingAssessment ? "Opening saved assessment" : "Assessment in progress"}
          </div>
          <h2>
            {loadingAssessment ? "Retrieving your" : "Examining your"}
            <br />
            <span>{loadingAssessment ? "saved results." : "project."}</span>
          </h2>
          <p className="live-file-name" title={fileName}>
            {fileName}
            <span className="header-separator"> / </span>
            {assessmentId ? `Record ${assessmentId}` : "Security assessment"}
          </p>
        </div>

        <div className="live-header-actions">
          {onReturnToDashboard && (
            <button className="live-dashboard-button" onClick={onReturnToDashboard}>
              <LayoutDashboard size={15} /> Dashboard
            </button>
          )}
          {onStopAssessment && (
            <button className="live-stop-button" onClick={onStopAssessment} disabled={isCancellingAssessment}>
              {isCancellingAssessment ? <Loader2 size={15} className="spin" /> : <X size={15} />}
              {isCancellingAssessment ? "Stopping…" : "Stop assessment"}
            </button>
          )}
        </div>

        <div className="progress-readout">
          <span>REPORTED STAGES</span>
          <strong>{completedCount}/{pipelineStages.length}</strong>
          <small className={`stream-connection ${connectionStatus}`}>
            <span />
            {connectionStatus === "connected"
              ? "LIVE UPDATES"
              : connectionStatus === "reconnecting"
                ? "RECONNECTING"
                : connectionStatus === "connecting"
                  ? "CONNECTING"
                  : "OFFLINE"}
          </small>
        </div>
      </div>

      <div className="progress-line">
        <div className="progress-fill" style={{ width: `${progress}%` }} />
      </div>

      <div className="execution-status-panel">
        <div className="execution-status-content">
          <div className="execution-note-icon">
            {runningStage ? <Loader2 size={18} className="spin" /> : <ShieldCheck size={18} />}
          </div>
          <div>
            <div className="execution-status-heading">
              {runningStage
                ? runningStage.label
                : latestEvent
                  ? "Latest assessment update"
                  : "Waiting for assessment updates"}
            </div>
            <div className="execution-status-message">
              {runningStage
                ? friendlyMessage(stages[runningStage.id]?.message) ||
                  "This stage is in progress."
                : latestEvent
                  ? friendlyMessage(latestEvent.message)
                  : "Progress appears here when the assessment reports new events."}
            </div>
          </div>
        </div>
        <div className="execution-status-waiting">
          {progress}% reported
        </div>
      </div>

      <div className="execution-layout">
        <div className="pipeline-panel">
          <div className="panel-heading">
            <div><span>01</span> ASSESSMENT JOURNEY</div>
            <div className="panel-live">
              <span />
              {connectionStatus === "connected" ? "UPDATING" : "STAGE STATUS"}
            </div>
          </div>

          <div className="pipeline-visual">
            {pipelineStages.map((stage, index) => {
              const Icon = stage.icon;
              const stageInfo = stages[stage.id];
              const status = String(stageInfo?.status || "WAITING").toUpperCase();

              const stateClass = isSuccessfulStage(status)
                ? "stage-completed"
                : ["FAILED", "ERROR", "FAIL", "SAFE_STOP"].includes(status)
                  ? "stage-failed"
                  : ["RUNNING", "RETRYING"].includes(status)
                    ? "stage-running"
                    : ["SKIPPED", "NOT_REQUIRED", "REJECTED"].includes(status)
                      ? "stage-skipped"
                      : "stage-waiting";

              return (
                <div className={`stage ${stateClass}`} key={stage.id}>
                  <div className="stage-node">
                    {["RUNNING", "RETRYING"].includes(status) ? (
                      <Loader2 size={15} className="spin" />
                    ) : isSuccessfulStage(status) ? (
                      <Check size={15} />
                    ) : ["FAILED", "ERROR", "FAIL", "SAFE_STOP"].includes(status) ? (
                      <X size={15} />
                    ) : (
                      <Icon size={15} />
                    )}
                  </div>
                  <div className="stage-copy">
                    <span>{String(index + 1).padStart(2, "0")}</span>
                    <strong>{stage.label}</strong>
                    <small>{formatStatus(status)}</small>
                    {stageInfo?.message && (
                      <p>{friendlyMessage(stageInfo.message)}</p>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="event-panel">
          <div className="panel-heading">
            <div><span>02</span> ASSESSMENT ACTIVITY</div>
            <Activity size={15} />
          </div>

          <div className="live-event-list" aria-live="polite">
            {events.length === 0 ? (
              <div className="empty-state">
                <Loader2 size={17} className="spin" />
                <p>
                  {loadingAssessment
                    ? "Loading the selected assessment…"
                    : "Waiting for the first assessment update…"}
                </p>
                <small>
                  No stage is marked successful unless its status supports that conclusion.
                </small>
              </div>
            ) : (
              events.slice().reverse().map((event, index) => (
                <div
                  className="live-event-row"
                  key={`${event.eventId || "event"}-${index}`}
                >
                  <span className="live-event-time">
                    {formatTime(event.timestamp)}
                  </span>
                  <span className={`live-event-status ${event.status?.toLowerCase()}`}>
                    {formatStatus(event.status)}
                  </span>
                  <div className="live-event-copy">
                    <strong>
                      {event.stage
                        ? friendlyStage(event.stage)
                        : humanize(event.eventType === "stream_error" ? "Connection issue" : event.eventType)}
                    </strong>
                    <p>{friendlyMessage(event.message)}</p>
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="execution-status-note">
            <div className="execution-note-icon"><LockKeyhole size={16} /></div>
            <div>
              <strong>Evidence before conclusions</strong>
              <p>
                Live updates describe reported activity. Controlled test results
                do not automatically mean the uploaded source was modified or
                a real-world vulnerability was independently confirmed.
              </p>
            </div>
          </div>
        </div>
      </div>

      <div className="execution-footer">
        <ShieldCheck size={16} />
        <span>
          A missing update means the stage is unknown or not yet reported—not that it passed.
        </span>
      </div>
    </section>
  );
}

function escapeReportHtml(value) {
  return String(value ?? "—").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[character]));
}

function downloadSecurityReport(result, format = "html") {
  const normalized = normalizeAssessmentResponse(result);
  const arena = normalized.arena || {};
  const stages = arena.stages || {};
  const understanding = stages.understanding || {};
  const verification = stages.verification || {};
  const assessment = normalized.assessment || {};
  const project = normalized.project || {};
  const evidence = Array.isArray(understanding.source_evidence)
    ? understanding.source_evidence
    : understanding.source_evidence && typeof understanding.source_evidence === "object"
      ? [understanding.source_evidence] : [];
  const status = arena.status || assessment.result_status || assessment.status || "UNKNOWN";
  const title = project.filename || assessment.filename || "ARENA Security Assessment";
  const evidenceMarkup = evidence.length ? evidence.map((item) => `
    <article class="evidence"><h3>${escapeReportHtml(item.file || item.path || "Source file")}</h3>
    <p>${item.truncated ? "Excerpt truncated to the assessment evidence limit." : "Source excerpt recorded during project understanding."}</p>
    <pre>${escapeReportHtml(item.content || item.code || "No source excerpt returned.")}</pre></article>`).join("") : `<p class="muted">No source excerpts were returned by this assessment.</p>`;
  const stageMarkup = Object.entries(stages).map(([name, value]) => `
    <tr><td>${escapeReportHtml(humanize(name))}</td><td>${escapeReportHtml(value?.status || "NOT_RETURNED")}</td><td>${escapeReportHtml(value?.reason || value?.message || "No explanation returned")}</td></tr>`).join("");
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeReportHtml(title)} — ARENA Security Report</title><style>
    :root{color-scheme:light;font-family:Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif;color:#172033;background:#f4f7fb}*{box-sizing:border-box}body{margin:0;padding:40px 20px}.sheet{max-width:1000px;margin:auto;background:#fff;border:1px solid #e0e7f0;border-radius:20px;overflow:hidden;box-shadow:0 18px 60px #10243a12}.hero{padding:38px;background:linear-gradient(125deg,#101d31,#183a4d);color:#fff}.brand{font-size:11px;letter-spacing:.18em;font-weight:800;color:#71dbe1}.hero h1{font-size:34px;margin:16px 0 8px}.hero p{color:#c4d4e4;margin:0}.meta{display:flex;flex-wrap:wrap;gap:10px;margin-top:24px}.pill{padding:8px 11px;border:1px solid #ffffff30;border-radius:999px;font-size:12px}.content{padding:30px 38px}.notice{padding:14px 16px;background:#f1f6fb;border-left:3px solid #2a9aa7;border-radius:8px;line-height:1.6;color:#44546a}.section{margin-top:30px}.section h2{font-size:17px;margin:0 0 14px}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.metric{padding:16px;border:1px solid #e4eaf1;border-radius:12px}.metric small{display:block;color:#64748b;font-size:10px;letter-spacing:.1em;font-weight:800}.metric strong{display:block;margin-top:7px;font-size:19px}.evidence{border:1px solid #e2e8f0;border-radius:12px;padding:16px;margin:12px 0;break-inside:avoid}.evidence h3{font-size:14px;margin:0 0 5px}.evidence p,.muted{font-size:12px;color:#64748b}.evidence pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#0d1726;color:#d7e7f6;border-radius:9px;padding:14px;font:11px/1.6 ui-monospace,SFMono-Regular,Consolas,monospace;max-height:420px;overflow:hidden}table{width:100%;border-collapse:collapse;font-size:12px}td,th{text-align:left;padding:10px;border-bottom:1px solid #e6ebf2;vertical-align:top}th{color:#53657a}.footer{padding:20px 38px;border-top:1px solid #e8edf3;color:#718096;font-size:11px}.toolbar{max-width:1000px;margin:0 auto 14px;display:flex;justify-content:flex-end;gap:8px}.toolbar button{border:0;border-radius:9px;padding:11px 15px;background:#14283e;color:white;font-weight:700;cursor:pointer}@media(max-width:650px){body{padding:12px}.hero,.content{padding:24px}.hero h1{font-size:27px}.grid{grid-template-columns:1fr}}@media print{body{padding:0;background:#fff}.sheet{border:0;border-radius:0;box-shadow:none}.toolbar{display:none}.hero{-webkit-print-color-adjust:exact;print-color-adjust:exact}.evidence pre{max-height:none;overflow:visible}}
    </style></head><body><div class="toolbar"><button onclick="window.print()">Print / Save as PDF</button></div><main class="sheet"><header class="hero"><div class="brand">ARENA · SECURITY INTELLIGENCE</div><h1>${escapeReportHtml(title)}</h1><p>Evidence-led assessment report · ${escapeReportHtml(status)}</p><div class="meta"><span class="pill">Assessment ${escapeReportHtml(assessment.assessment_id || normalized.assessment_id || "Not returned")}</span><span class="pill">Created ${escapeReportHtml(assessment.created_at || "Date not reported")}</span><span class="pill">Files in scope ${escapeReportHtml(project.files_extracted ?? assessment.files_extracted ?? "Not reported")}</span></div></header><div class="content"><div class="notice"><strong>Interpretation boundary:</strong> Predictions are hypotheses. Verification claims are limited to the method and evidence actually reported. This report is not a security guarantee or certification.</div><section class="section"><h2>Assessment signals</h2><div class="grid"><div class="metric"><small>ASSESSMENT OUTCOME</small><strong>${escapeReportHtml(status)}</strong></div><div class="metric"><small>VERIFICATION</small><strong>${escapeReportHtml(verification.status || "Not reported")}</strong></div><div class="metric"><small>PROJECT SUMMARY</small><strong>${escapeReportHtml(understanding.project_summary || "Not returned")}</strong></div><div class="metric"><small>ASSESSMENT SCOPE</small><strong>${escapeReportHtml(arena.assessment_scope || "Not reported")}</strong></div></div></section><section class="section"><h2>Source evidence</h2>${evidenceMarkup}</section><section class="section"><h2>Reported pipeline outcomes</h2><table><thead><tr><th>Stage</th><th>Status</th><th>Explanation</th></tr></thead><tbody>${stageMarkup || "<tr><td colspan=\"3\">No stage details returned.</td></tr>"}</tbody></table></section></div><footer class="footer">Generated by ARENA. Share only with recipients authorized to view the included project metadata and source excerpts. Unknown values are not treated as passed.</footer></main></body></html>`;
  const blob = new Blob([html], { type: "text/html;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  const safeName = String(title).replace(/[^a-z0-9-_]+/gi, "-").replace(/^-|-$/g, "").slice(0, 60) || "arena-assessment";
  anchor.href = url;
  anchor.download = `${safeName}-arena-security-report.html`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function EvidenceExplorer({ understanding, attack, checker }) {
  const [query, setQuery] = useState("");
  const [expanded, setExpanded] = useState(0);
  const evidence = Array.isArray(understanding?.source_evidence)
    ? understanding.source_evidence
    : understanding?.source_evidence && typeof understanding.source_evidence === "object"
      ? [understanding.source_evidence] : [];
  const references = Array.isArray(attack?.source_references)
    ? attack.source_references
    : attack?.source_references ? [attack.source_references] : [];
  const checkerIssues = Array.isArray(checker?.issues) ? checker.issues : [];
  const filtered = evidence.filter((item) => {
    const haystack = `${item.file || item.path || ""} ${item.content || item.code || ""}`.toLowerCase();
    return haystack.includes(query.trim().toLowerCase());
  });
  return (
    <article className="security-detail-panel evidence-explorer-panel">
      <div className="evidence-explorer-heading"><div><CardHeading eyebrow="DETERMINISTIC SOURCE RECORD" title="Evidence explorer" /><p className="summary">Browse source excerpts captured during project understanding. These excerpts are evidence context, not proof of exploitability.</p></div><span className="evidence-count-chip">{evidence.length} FILES</span></div>
      <label className="evidence-search"><Search size={16}/><input value={query} onChange={(event) => { setQuery(event.target.value); setExpanded(0); }} placeholder="Filter by file name or source text" aria-label="Filter evidence"/></label>
      {references.length > 0 && <div className="evidence-reference-row"><span>ATTACK REFERENCES</span>{references.map((reference, index) => <code key={`${reference}-${index}`}>{typeof reference === "string" ? reference : JSON.stringify(reference)}</code>)}</div>}
      {filtered.length ? <div className="evidence-file-list">{filtered.map((item, index) => { const filename = item.file || item.path || `Evidence file ${index + 1}`; const content = item.content || item.code || "No source excerpt returned."; return <div className={`evidence-file-card ${expanded === index ? "is-expanded" : ""}`} key={`${filename}-${index}`}><button type="button" className="evidence-file-toggle" onClick={() => setExpanded(expanded === index ? -1 : index)}><span className="evidence-file-icon"><FileCode2 size={17}/></span><span className="evidence-file-name"><strong>{filename}</strong><small>{item.truncated ? "Excerpt truncated" : "Captured source excerpt"}</small></span><span className="evidence-file-size">{content.length.toLocaleString()} chars</span><ChevronRight size={16}/></button>{expanded === index && <div className="evidence-file-detail"><div className="evidence-file-toolbar"><span>{item.truncated ? "PARTIAL SOURCE EXCERPT" : "SOURCE EXCERPT"}</span><button type="button" onClick={() => navigator.clipboard?.writeText(content)}><Copy size={13}/> Copy excerpt</button></div><pre>{content}</pre><p>Source path: <code>{filename}</code>. ARENA records this excerpt as project context; it does not imply that the source was executed.</p></div>}</div>; })}</div> : <div className="evidence-empty"><FileCode2 size={20}/><strong>{evidence.length ? "No evidence matches this filter" : "No source excerpts returned"}</strong><span>{evidence.length ? "Try another filename or keyword." : "The assessment did not provide deterministic source excerpts for this run."}</span></div>}
      {checkerIssues.length > 0 && <div className="evidence-checker-note"><ShieldAlert size={15}/><span>Checker recorded {checkerIssues.length} issue(s). Review the hypothesis quality check above before interpreting the referenced evidence.</span></div>}
    </article>
  );
}

function ResultsView({ result, onReset, onOpenReadiness }) {
  const [activeSection, setActiveSection] = useState("overview");
  const normalized = normalizeAssessmentResponse(result);
  const arena = normalized.arena || {};
  const project = normalized.project || {};
  const assessment = normalized.assessment || {};
  const stages = arena.stages || {};
  const status = String(
    arena.status || assessment.result_status || normalized.result_status ||
    assessment.status || normalized.status || "UNKNOWN"
  ).toUpperCase();
  const checker = stages.checker || {};
  const verification = stages.verification || {};
  const retest = stages.retest || {};
  const supervisor = stages.supervisor || {};
  const attack = stages.attacker || {};
  const repair = stages.repair || {};
  const understanding = stages.understanding || {};
  const failure = stages.failure_analysis || {};
  const predictions = Array.isArray(stages.prediction?.raw?.top_vulnerabilities)
    ? stages.prediction.raw.top_vulnerabilities : [];
  const verified = verification.verified === true;
  const successfulOutcome = ["ROBUST", "REPAIR_SUCCESSFUL"].includes(status);
  const outcomeLabel = {
    ROBUST: "This controlled assessment did not demonstrate the predicted weakness. It does not guarantee that the project is secure.",
    REPAIR_SUCCESSFUL: "A repair-related outcome was reported. Review the repair mode and source-modification evidence before treating this as a real fix.",
    SAFE_STOP: "The assessment paused because of a safety condition. No unverified hypothesis should be treated as a confirmed vulnerability.",
    UNVERIFIED: "The result is inconclusive. Do not report an unverified hypothesis as a confirmed vulnerability.",
    WEAKNESS_REMAINS: "The assessment reports that a weakness remains after its retest.",
    FAILED: "The assessment did not finish successfully. Review the available stage results and recorded error.",
    SIMULATED_RETEST_PASS: "A controlled retest scenario passed. This alone does not mean the uploaded source was patched or independently retested.",
    NO_WEAKNESS_DEMONSTRATED: "No weakness was demonstrated in the available test scenario. This is not proof of security."
  }[status] || "Review the evidence and individual stage outcomes. This status is not a security guarantee.";
  const assessmentId = assessment.assessment_id || normalized.assessment_id || "Not returned";
  const [showReadinessPrompt, setShowReadinessPrompt] = useState(false);
  const [readinessPromptDismissed, setReadinessPromptDismissed] = useState(false);

  useEffect(() => {
    if (activeSection !== "activity" || assessmentId === "Not returned" || readinessPromptDismissed) return;
    const promptKey = `arena.readiness.prompt.v1.${assessmentId}`;
    try {
      if (sessionStorage.getItem(promptKey) === "shown") return;
      sessionStorage.setItem(promptKey, "shown");
    } catch {
      // The prompt remains available for this view if session storage is blocked.
    }
    const timer = window.setTimeout(() => setShowReadinessPrompt(true), 0);
    return () => window.clearTimeout(timer);
  }, [activeSection, assessmentId, readinessPromptDismissed]);

  const navigation = [
    { id: "overview", label: "Executive overview", detail: "Outcome and key signals", icon: LayoutDashboard },
    { id: "project", label: "Project context", detail: "Codebase understanding and attack surfaces", icon: FileCode2 },
    
    { id: "risks", label: "Risk hypotheses", detail: "Model estimates and test", icon: Radar },
    { id: "verification", label: "Verification lab", detail: "Checker and evidence", icon: SearchCheck },
    { id: "remediation", label: "Remediation plan", detail: "Root cause and retest", icon: ClipboardCheck },
    { id: "activity", label: "Run record", detail: "Stage states and metadata", icon: Activity },
  ];
  const NavIcon = navigation.find((item) => item.id === activeSection)?.icon || LayoutDashboard;

  return (
    <section className="results-screen security-workbench">
      {showReadinessPrompt && (
        <div className="arena-readiness-dialog-backdrop" role="presentation" onMouseDown={(event) => {
          if (event.target === event.currentTarget) {
            setShowReadinessPrompt(false);
            setReadinessPromptDismissed(true);
          }
        }}>
          <section className="arena-readiness-dialog" role="dialog" aria-modal="true" aria-labelledby="arena-readiness-dialog-title">
            <button type="button" className="arena-readiness-dialog-close" aria-label="Close production readiness prompt" onClick={() => {
              setShowReadinessPrompt(false);
              setReadinessPromptDismissed(true);
            }}><X size={18} /></button>
            <div className="arena-readiness-dialog-orbit"><Gauge size={28} /></div>
            <span className="arena-guide-kicker">NEXT STAGE · PRODUCTION READINESS</span>
            <h2 id="arena-readiness-dialog-title">Will it hold up beyond the security assessment?</h2>
            <p>Security Command has recorded the assessment evidence. The next review looks at a different question: is the project prepared to operate reliably in production?</p>
            <div className="arena-readiness-dialog-points">
              <span><Gauge size={15} /> Scale & performance</span>
              <span><Rocket size={15} /> Deployment & operations</span>
              <span><HeartPulse size={15} /> Reliability & recovery</span>
              <span><ShieldCheck size={15} /> Security & policies</span>
            </div>
            <p className="arena-readiness-dialog-note">This is a separate engineering review, not a production certification or guarantee. It helps surface areas that your team should validate before release.</p>
            <div className="arena-readiness-dialog-actions">
              <button type="button" className="arena-guide-secondary" onClick={() => {
                setShowReadinessPrompt(false);
                setReadinessPromptDismissed(true);
              }}>Review this report first</button>
              <button type="button" className="arena-guide-primary" onClick={() => {
                setShowReadinessPrompt(false);
                setReadinessPromptDismissed(true);
                onOpenReadiness?.();
              }}>Continue to Production Readiness <ArrowRight size={16} /></button>
            </div>
          </section>
        </div>
      )}
      <div className="security-report-head">
        <div className="security-report-heading">
          <div className="eyebrow"><span className="complete-eyebrow-dot" /> SECURITY INTELLIGENCE / ASSESSMENT REPORT</div>
          <h2>Threat <span>observatory</span></h2>
          <p className="results-project-name" title={project.filename || assessment.filename || ""}>
            <FileCode2 size={14} /> {project.filename || assessment.filename || "Project assessment"}
            <span className="header-separator"> / </span> {assessmentId === "Not returned" ? "Assessment record" : `ID ${assessmentId}`}
          </p>
        </div>
        <div className="security-report-actions">
          <span className={`security-status-chip ${successfulOutcome ? "is-positive" : "is-caution"}`}><span />{formatStatus(status)}</span>
          <button type="button" className="secondary-button" onClick={() => downloadSecurityReport(result)}><Download size={15} /> Export report</button>
          <button type="button" className="secondary-button" onClick={onReset}><RefreshCw size={15} /> New assessment</button>
        </div>
      </div>

      <section className="proof-command-hero" aria-label="Security proof overview">
        <div className="proof-hero-grid" />
        <div className="proof-hero-main">
          <div className="proof-hero-kicker"><span className="proof-pulse" /> ARENA SECURITY PROOF CENTER <span className="proof-kicker-divider" /> ASSESSMENT #{String(assessmentId).slice(-8)}</div>
          <h1>Know what was found.<br /><em>See what was proven.</em></h1>
          <p className="proof-hero-description">An evidence-led view of this assessment — from project understanding to controlled verification and remediation guidance.</p>
          <div className="proof-hero-tags">
            <span><ShieldCheck size={13} /> Evidence-led</span>
            <span><Activity size={13} /> {formatStatus(status)}</span>
            <span><FileCode2 size={13} /> {project.filename || assessment.filename || "Project assessment"}</span>
          </div>
        </div>
        <div className="proof-hero-orbit" aria-label={`Assessment outcome ${formatStatus(status)}`}>
          <div className="proof-orbit-ring proof-orbit-ring-a" />
          <div className="proof-orbit-ring proof-orbit-ring-b" />
          <div className="proof-orbit-core">
            <ShieldCheck size={31} strokeWidth={1.5} />
            <span>ASSESSMENT</span>
            <strong>{successfulOutcome ? "REVIEWED" : status === "FAILED" ? "INCOMPLETE" : "RECORDED"}</strong>
          </div>
          <i className="proof-orbit-node proof-node-one" /><i className="proof-orbit-node proof-node-two" /><i className="proof-orbit-node proof-node-three" />
        </div>
        <div className="proof-hero-footer"><span>ASSESSMENT SCOPE <b>{arena.assessment_scope || "As reported by the run"}</b></span><span>RISK POSTURE <b>{humanize(supervisor.risk_level || "Not rated")}</b></span><span>FILES IN SCOPE <b>{project.files_extracted ?? assessment.files_extracted ?? "Not reported"}</b></span></div>
      </section>

      <div className="proof-signal-strip" aria-label="Assessment signals">
        <div className="proof-signal"><span className="proof-signal-icon cyan"><Radar size={17} /></span><div><small>RISK HYPOTHESES</small><strong>{predictions.length || "—"}</strong><em>Model estimates</em></div></div>
        <div className="proof-signal"><span className="proof-signal-icon violet"><ShieldCheck size={17} /></span><div><small>VERIFICATION</small><strong>{verified ? "Reported" : "Not confirmed"}</strong><em>{formatStatus(verification.status)}</em></div></div>
        <div className="proof-signal"><span className="proof-signal-icon amber"><ClipboardCheck size={17} /></span><div><small>REMEDIATION</small><strong>{repair.repair_name ? "Available" : "Not reported"}</strong><em>{repair.source_project_modified === true ? "Source modification reported" : "Guidance / review only"}</em></div></div>
        <div className="proof-signal"><span className="proof-signal-icon green"><RefreshCw size={17} /></span><div><small>FINAL RETEST</small><strong>{formatStatus(retest.status)}</strong><em>{retest.source_retested === true ? "Source retest reported" : "Scope not confirmed"}</em></div></div>
      </div>

      <div className="security-workbench-layout">
        <aside className="security-sidebar" aria-label="Assessment report sections">
          <div className="security-sidebar-label">REPORT NAVIGATION</div>
          <div className="security-sidebar-project">
            <div className="security-sidebar-project-icon"><ShieldCheck size={19} /></div>
            <div><strong>Assessment workspace</strong><span>Evidence-led review</span></div>
          </div>
          <nav className="security-report-nav">
            {navigation.map((item, index) => {
              const Icon = item.icon;
              return <button type="button" key={item.id} className={`security-nav-item ${activeSection === item.id ? "active" : ""}`} onClick={() => setActiveSection(item.id)} aria-current={activeSection === item.id ? "page" : undefined}>
                <span className="security-nav-icon"><Icon size={17} /></span>
                <span className="security-nav-copy"><strong>{item.label}</strong><small>{item.detail}</small></span>
                {activeSection === item.id ? <ChevronRight size={15} className="security-nav-chevron" /> : <span className="security-nav-index">0{index + 1}</span>}
              </button>;
            })}
          </nav>
          <div className="security-sidebar-note"><ShieldAlert size={16} /><div><strong>Evidence boundary</strong><p>Predictions are hypotheses. Only reported evidence supports a verification claim.</p></div></div>
          <button type="button" className="security-sidebar-new" onClick={onReset}><RotateCcw size={15} /> Start another review</button>
        </aside>

        <div className="security-report-content" key={activeSection}>
          <div className="security-section-heading">
            <div><span className="security-section-kicker">ASSESSMENT CONSOLE / {navigation.find((item) => item.id === activeSection)?.label.toUpperCase()}</span><h3><NavIcon size={20} /> {navigation.find((item) => item.id === activeSection)?.label}</h3></div>
            <span className="security-section-step">SECTION {String(navigation.findIndex((item) => item.id === activeSection) + 1).padStart(2, "0")} / 06</span>
          </div>

          {activeSection === "overview" && <div className="security-view-stack">
            <div className={`security-outcome-panel ${successfulOutcome ? "positive" : "caution"}`}>
              <div className="security-outcome-symbol">{successfulOutcome ? <CheckCircle2 size={25} /> : <ShieldAlert size={25} />}</div>
              <div className="security-outcome-copy"><span>ASSESSMENT OUTCOME</span><h4>{formatStatus(status)}</h4><p>{outcomeLabel}</p></div>
              <div className="security-outcome-side"><span>RISK POSTURE</span><strong>{humanize(supervisor.risk_level || "Not rated")}</strong><small>{project.files_extracted ?? assessment.files_extracted ?? 0} files in scope</small></div>
            </div>
            <div className="security-overview-grid">
              <article className="security-insight-panel security-insight-primary"><div className="security-panel-topline"><span><BrainCircuit size={16} /> </span><span className="security-panel-live">REPORTED</span></div><h4>{project.filename || assessment.filename || "Project assessment"}</h4><p>{friendlyMessage(understanding.project_summary || "The assessment did not return a project summary.")}</p><button type="button" className="security-text-action" onClick={() => setActiveSection("project")}>Explore project context <ArrowRight size={14} /></button></article>
              <article className="security-insight-panel"><div className="security-panel-topline"><span><Crosshair size={16} /> PRIMARY TEST TARGET</span></div><h4>{formatVulnerability(supervisor.primary_target || attack.vulnerability)}</h4><p>{friendlyMessage(supervisor.reasoning || "No target-selection explanation was returned.")}</p><button type="button" className="security-text-action" onClick={() => setActiveSection("risks")}>Inspect risk hypotheses <ArrowRight size={14} /></button></article>
              <article className="security-insight-panel"><div className="security-panel-topline"><span><ShieldCheck size={16} /> VERIFICATION POSTURE</span><StatusPill status={verification.status} /></div><h4>{verified ? "Verification reported" : "No confirmed verification"}</h4><p>{friendlyMessage(verification.reason || "No verification explanation was returned.")}</p><button type="button" className="security-text-action" onClick={() => setActiveSection("verification")}>Review evidence <ArrowRight size={14} /></button></article>
              <article className="security-insight-panel"><div className="security-panel-topline"><span><ClipboardCheck size={16} /> NEXT ACTION</span></div><h4>{humanize(repair.repair_name || "Review suggested improvements")}</h4><p>{friendlyMessage(repair.repair_strategy || repair.reason || "No repair guidance was returned for this assessment.")}</p><button type="button" className="security-text-action" onClick={() => setActiveSection("remediation")}>Open remediation plan <ArrowRight size={14} /></button></article>
            </div>
            <div className="security-caveat-strip"><LockKeyhole size={16} /><p><strong>Interpretation guardrail</strong> — controlled test fixtures, model predictions, and simulated retests are not equivalent to independently exercising the uploaded application or confirming a production vulnerability.</p></div>
            {arena.error && <div className="error-banner"><ShieldAlert size={17} /><span>{friendlyMessage(arena.error)}</span></div>}
          </div>}

          {activeSection === "project" && <div className="security-view-stack">
            <article className="security-detail-panel"><CardHeading eyebrow="CODEBASE UNDERSTANDING" title="Project summary" /><p className="summary">{friendlyMessage(understanding.project_summary || "Project summary unavailable.")}</p><div className="security-detail-grid"><InfoRow label="Technologies" value={formatList(understanding.technologies)} /><InfoRow label="Entry points" value={formatList(understanding.entry_points)} /><InfoRow label="Files extracted" value={project.files_extracted ?? assessment.files_extracted ?? "—"} /><InfoRow label="Assessment scope" value={arena.assessment_scope || "Not reported"} /></div></article>
            <article className="security-detail-panel"><CardHeading eyebrow="EXPOSURE MAP" title="Potential attack surfaces" /><div className="security-surface-list">{Array.isArray(understanding.attack_surfaces) && understanding.attack_surfaces.length ? understanding.attack_surfaces.map((item, index) => { const surface = typeof item === "string" ? item : item?.surface; const risk = typeof item === "object" ? item?.risk : null; return <div className="security-surface-row" key={`${surface || "surface"}-${index}`}><span className="security-surface-index">{String(index + 1).padStart(2, "0")}</span><div><strong>{surface || "Unspecified surface"}</strong>{risk && <small>{humanize(risk)} risk</small>}</div><Radar size={16} /></div>; }) : <EmptyState text="No attack surfaces were returned by project understanding." />}</div></article>
            <article className="security-detail-panel"><CardHeading eyebrow="SUPERVISOR DECISION" title="Why this assessment focus was selected" /><div className="security-highlight-line"><Target size={18} /><div><span>PRIMARY TEST TARGET</span><strong>{formatVulnerability(supervisor.primary_target)}</strong></div></div><p className="summary">{friendlyMessage(supervisor.reasoning || "No decision explanation was returned.")}</p><div className="agent-tags">{(Array.isArray(supervisor.selected_agents) ? supervisor.selected_agents : []).map((agent) => <span key={agent}><Bot size={11} />{friendlyStage(agent)}</span>)}</div><div className="security-detail-grid"><InfoRow label="Project type" value={supervisor.project_type || "Not reported"} /><InfoRow label="Risk level" value={supervisor.risk_level || "Not rated"} /><InfoRow label="Execution policy" value={supervisor.execution_policy || "Not reported"} /><InfoRow label="Human approval required" value={supervisor.human_approval_required === true ? "Yes" : supervisor.human_approval_required === false ? "No" : "Unknown"} /></div></article>
          </div>}

          {activeSection === "risks" && <div className="security-view-stack">
            <article className="security-detail-panel"><CardHeading eyebrow="MODEL OUTPUT / NOT CONFIRMED" title="Predicted vulnerability priorities" /><p className="verification-reason">These probabilities are model estimates, not proof that a vulnerability exists in the uploaded project.</p><div className="security-prediction-list">{predictions.length ? predictions.map((item, index) => { const probability = Number(item?.probability); const percentage = Math.min(Math.max((Number.isFinite(probability) ? probability : 0) * 100, 0), 100); return <div className="security-prediction-row" key={item.vulnerability || index}><div className="security-prediction-rank">{String(index + 1).padStart(2, "0")}</div><div className="security-prediction-body"><div><strong>{formatVulnerability(item.vulnerability)}</strong><span>{percentage.toFixed(1)}% estimate</span></div><div className="risk-track"><div className="risk-fill" style={{ width: `${percentage}%` }} /></div></div></div>; }) : <EmptyState text="No vulnerability rankings were returned." />}</div></article>
            <article className="security-detail-panel"><CardHeading eyebrow="GENERATED TEST HYPOTHESIS" title="Proposed security test" /><div className="security-highlight-line"><Crosshair size={18} /><div><span>TEST NAME</span><strong>{humanize(attack.attack_name || "No supported test generated")}</strong></div></div><div className="security-detail-grid"><InfoRow label="Potential weakness" value={formatVulnerability(attack.vulnerability)} /><InfoRow label="Target" value={attack.target || "—"} /><InfoRow label="Severity estimate" value={attack.severity || "—"} /><InfoRow label="Verification support" value={attack.verification_supported === true ? "Reported supported" : attack.verification_supported === false ? "Reported unsupported" : "Not reported"} /></div><div className="security-code-value"><span>TEST INPUT</span><pre>{attack.test_input || "No test input was returned."}</pre></div></article>
          </div>}

          {activeSection === "verification" && <div className="security-view-stack">
            <article className="security-detail-panel"><div className="security-panel-title-row"><CardHeading eyebrow="INDEPENDENT REVIEW" title="Hypothesis quality check" /><StatusPill status={checker.status} /></div><div className="security-check-grid"><CheckMetric label="Target is valid" value={checker.target_valid} /><CheckMetric label="Matches the weakness" value={checker.vulnerability_aligned} /><CheckMetric label="Grounded in this project" value={checker.project_grounded} /><CheckMetric label="Ready for verification" value={checker.verification_ready} /></div><p className="summary">{friendlyMessage(checker.feedback || checker.reason || "No independent review explanation was returned.")}</p>{Array.isArray(checker.issues) && checker.issues.length > 0 && <><div className="field-label">Reported review issues</div><ul className="detail-list">{checker.issues.map((issue, index) => <li key={index}>{friendlyMessage(issue)}</li>)}</ul></>}</article>
            <article className="security-detail-panel"><div className="security-panel-title-row"><CardHeading eyebrow="EVIDENCE REVIEW" title="Verification outcome" /><StatusPill status={verification.status} /></div><p className="summary">{friendlyMessage(verification.reason || "No verification explanation was returned.")}</p><div className="security-detail-grid"><InfoRow label="Explicitly verified" value={verified ? "Yes" : verification.verified === false ? "No" : "Unknown"} /><InfoRow label="Potential weakness" value={formatVulnerability(verification.vulnerability)} /><InfoRow label="Verification scope" value={humanize(verification.verification_scope || "Not reported")} /><InfoRow label="Source exercised" value={verification.source_exercised === true ? "Reported yes" : verification.source_exercised === false ? "Reported no" : "Unknown"} /><InfoRow label="Source vulnerability confirmed" value={verification.source_vulnerability_confirmed === true ? "Reported yes" : verification.source_vulnerability_confirmed === false ? "Reported no" : "Unknown"} /></div><div className="security-caveat-strip"><ShieldAlert size={16} /><p>Verification results must be interpreted within the scope and method actually reported. An unknown field is not a pass.</p></div></article>
            <EvidenceExplorer understanding={understanding} attack={attack} checker={checker} />
          </div>}

          {activeSection === "remediation" && <div className="security-view-stack">
            <article className="security-detail-panel"><CardHeading eyebrow="ROOT-CAUSE ANALYSIS" title="Assessment failure analysis" /><div className="security-detail-grid"><div className="security-long-field"><span>ROOT CAUSE</span><p>{friendlyMessage(failure.root_cause || failure.reason || "Not performed or not reported.")}</p></div><div className="security-long-field"><span>AFFECTED COMPONENT</span><p>{failure.affected_component || "Not reported"}</p></div><div className="security-long-field"><span>POTENTIAL IMPACT</span><p>{failure.impact || "Not reported"}</p></div></div></article>
            <article className="security-detail-panel"><CardHeading eyebrow="REMEDIATION ADVISORY" title="Suggested improvements" /><div className="security-highlight-line"><Sparkles size={18} /><div><span>REPAIR GUIDANCE</span><strong>{humanize(repair.repair_name || "No repair guidance returned")}</strong></div></div><p className="summary">{friendlyMessage(repair.repair_strategy || repair.reason || "No repair guidance was returned for this assessment.")}</p>{repair.expected_behavior && <div className="security-long-field"><span>EXPECTED BEHAVIOR AFTER A FIX</span><p>{repair.expected_behavior}</p></div>}<div className="security-detail-grid"><InfoRow label="Uploaded source modified" value={repair.source_project_modified === true ? "Yes, reported" : repair.source_project_modified === false ? "No" : "Unknown"} /><InfoRow label="Repair method" value={humanize(repair.mode || "Not specified")} /><InfoRow label="Repair verified" value={repair.verified === true ? "Reported yes" : repair.verified === false ? "Reported no" : "Unknown"} /></div><div className="field-label">Files to review</div><div className="security-file-list">{Array.isArray(repair.files_to_review) && repair.files_to_review.length ? repair.files_to_review.map((file) => <div className="file-pill" key={file}><FileArchive size={14} />{file}</div>) : <span className="empty-inline">No file list returned.</span>}</div></article>
            <article className="security-detail-panel"><div className="security-panel-title-row"><CardHeading eyebrow="FINAL RECHECK" title="Retest outcome" /><StatusPill status={retest.status} /></div><p className="summary">{friendlyMessage(retest.reason || "A retest outcome was not reported.")}</p><div className="security-detail-grid"><InfoRow label="Verified against uploaded source" value={retest.verified === true ? "Reported yes" : retest.verified === false ? "Reported no" : "Unknown"} /><InfoRow label="Retest method" value={humanize(retest.mode || "Not specified")} /><InfoRow label="Validation type" value={humanize(retest.validation_type || "Not reported")} /><InfoRow label="Source retested" value={retest.source_retested === true ? "Reported yes" : retest.source_retested === false ? "Reported no" : "Unknown"} /></div></article>
          </div>}

          {activeSection === "activity" && <div className="security-view-stack">
            <article className="security-detail-panel"><CardHeading eyebrow="ASSESSMENT RECORD" title="Run metadata" /><div className="security-detail-grid"><InfoRow label="Record ID" value={assessmentId} /><InfoRow label="Created" value={formatDate(assessment.created_at)} /><InfoRow label="Completed" value={formatDate(assessment.completed_at)} /><InfoRow label="Run status" value={formatStatus(assessment.status)} /><InfoRow label="Outcome" value={formatStatus(status)} /><InfoRow label="Assessment scope" value={arena.assessment_scope || "Not reported"} /><InfoRow label="Files extracted" value={project.files_extracted ?? assessment.files_extracted ?? "—"} /><InfoRow label="Risk level" value={supervisor.risk_level || "Not rated"} /></div>{assessment.error && <div className="error-banner"><ShieldAlert size={17} /><span>{friendlyMessage(assessment.error)}</span></div>}</article>
            <article className="security-detail-panel"><CardHeading eyebrow="STAGE-BY-STAGE RECORD" title="Reported stage outcomes" /><div className="security-stage-list">{pipelineStages.map((stage) => { const value = stages[stage.id]; const stageStatus = value?.status || "NOT_RETURNED"; return <div className="security-stage-row" key={stage.id}><div className="security-stage-icon"><stage.icon size={16} /></div><div className="security-stage-copy"><strong>{stage.label}</strong><p>{friendlyMessage(value?.reason || value?.error || (value ? value.message || "A result was returned for this stage." : "No result was reported for this stage."))}</p></div><span className={`risk-value stage-status ${statusClass(stageStatus)}`}>{formatStatus(stageStatus)}</span></div>; })}</div></article>
            <article className="security-detail-panel"><CardHeading eyebrow="CONFIDENCE BOUNDARY" title="How to interpret this record" /><p className="summary">A predicted risk is not a confirmed vulnerability. A successful controlled test scenario is not the same as modifying the uploaded project and independently verifying the fix.</p><div className="security-detail-grid"><InfoRow label="Security guarantee" value={arena.security_guarantee === true ? "Reported yes" : arena.security_guarantee === false ? "No guarantee reported" : "Not reported"} /><InfoRow label="Source modified" value={repair.source_project_modified === true ? "Reported yes" : repair.source_project_modified === false ? "No" : "Unknown"} /><InfoRow label="Verification status" value={formatStatus(verification.status)} /><InfoRow label="Retest status" value={formatStatus(retest.status)} /></div></article>
            <article className="arena-next-stage-card">
              <div className="arena-next-stage-symbol"><Gauge size={22} /></div>
              <div className="arena-next-stage-copy">
                <span>YOUR NEXT ENGINEERING CHECKPOINT</span>
                <h3>Security assessed. Now examine production readiness.</h3>
                <p>Continue into scale, performance, deployment, reliability, recovery, and engineering quality reviews. Your security assessment record remains saved.</p>
              </div>
              <button type="button" className="arena-guide-primary" onClick={() => onOpenReadiness?.()}>Enter Production Readiness <ArrowRight size={16} /></button>
            </article>
          </div>}
          <div className="security-report-bottomline"><span><ShieldCheck size={14} /> Evidence-led assessment</span><span>Unknown ≠ passed · Prediction ≠ confirmation</span></div>
        </div>
      </div>
    </section>
  );
}

function StatusPill({ status }) {
  const value = String(status || "UNKNOWN").toUpperCase();
  const kind = ["PASS", "COMPLETED"].includes(value)
    ? "passed"
    : ["FAIL", "FAILED", "ERROR", "SAFE_STOP"].includes(value)
      ? "failed"
      : "unknown";

  return (
    <div className={`verification-status ${kind}`}>
      <span className="verification-dot" />
      {formatStatus(value)}
    </div>
  );
}

function CheckMetric({ label, value }) {
  const good = value === true;
  const bad = value === false;
  const unknown = !good && !bad;

  return (
    <div className="check-metric">
      <span className={good ? "metric-pass" : bad ? "metric-fail" : "metric-unknown"}>
        {unknown ? <Circle size={11} /> : good ? <Check size={11} /> : <X size={11} />}
      </span>
      <span>
        {label}: {unknown ? "Unknown" : good ? "Yes" : "No"}
      </span>
    </div>
  );
}

function CardHeading({ eyebrow, title }) {
  return (
    <div className="card-heading">
      <div className="card-eyebrow">{eyebrow}</div>
      <h3>{title}</h3>
    </div>
  );
}

function InfoRow({ label, value, monospace = false }) {
  return (
    <div className="info-row">
      <span>{label}</span>
      <strong
        className={`${monospace ? "monospace " : ""}breakable-value`}
        title={typeof value === "string" ? value : undefined}
      >
        {value ?? "—"}
      </strong>
    </div>
  );
}

function EmptyState({ text }) {
  return <div className="empty-state">{text}</div>;
}

function formatList(value) {
  if (Array.isArray(value)) return value.length ? value.join(", ") : "—";
  return value || "—";
}

function formatFileSize(bytes) {
  if (!bytes) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

function formatTime(value) {
  if (!value) return "--:--:--";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleTimeString();
}

function formatVulnerability(value) {
  if (!value) return "Not reported";
  return String(value)
    .replace(/_/g, " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function ArenaSettingsModal({ onClose, onLogout, moduleVisibility, onToggleModule }) {
  const [usage, setUsage] = useState({ loading: true, error: "", used_bytes: 0, limit_bytes: 300 * 1024 * 1024, remaining_bytes: 300 * 1024 * 1024, breakdown: {} });
  const [githubBusy, setGithubBusy] = useState(false);
  const [githubMessage, setGithubMessage] = useState("");
  const [clearBusy, setClearBusy] = useState(false);
  const [clearMessage, setClearMessage] = useState("");
  const [confirmClear, setConfirmClear] = useState(false);
  const [confirmLogout, setConfirmLogout] = useState(false);
  const [user] = useState(() => {
    try { return JSON.parse(sessionStorage.getItem("arena.auth.user") || "{}"); }
    catch { return {}; }
  });

  const refreshUsage = useCallback(async () => {
    setUsage(current => ({ ...current, loading: true, error: "" }));
    try {
      const token = sessionStorage.getItem("arena.auth.token");
      const response = await fetch(`${API_URL}/arena/usage`, {
        method: "GET",
        credentials: "include",
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(response.status === 401
          ? "Your ARENA session expired. Sign in again."
          : data.detail || "Could not load workspace usage.");
      }
      setUsage({ ...data, loading: false, error: "" });
    } catch (error) {
      setUsage(current => ({ ...current, loading: false, error: error.message || "Could not load workspace usage." }));
    }
  }, []);

  useEffect(() => { refreshUsage(); }, [refreshUsage]);

  const disconnectGitHub = async () => {
    setGithubBusy(true);
    setGithubMessage("");
    try {
      const token = sessionStorage.getItem("arena.auth.token");
      const response = await fetch(`${API_URL}/arena/github/disconnect`, {
        method: "POST",
        credentials: "include",
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(response.status === 401
        ? "Your ARENA session expired. Sign in again."
        : data.detail || "Could not disconnect GitHub. Please retry.");
      setGithubMessage(data.message || "GitHub disconnected from this browser session.");
    } catch (error) {
      setGithubMessage(error.message || "Could not disconnect GitHub.");
    } finally {
      setGithubBusy(false);
    }
  };

  const clearCache = async () => {
    setClearBusy(true);
    setClearMessage("");
    try {
      [SECURITY_STATE_KEY, READINESS_STATE_KEY, "arena.active.product.v1"].forEach(key => localStorage.removeItem(key));
      await new Promise(resolve => {
        if (!indexedDB) return resolve();
        const request = indexedDB.deleteDatabase(FILE_VAULT_DB);
        request.onsuccess = request.onerror = request.onblocked = resolve;
      });
      setClearMessage("Local browser cache cleared. Server-side projects and reports were not deleted.");
    } catch {
      setClearMessage("Some browser cache data could not be cleared. Close other ARENA tabs and retry.");
    } finally {
      setClearBusy(false);
      setConfirmClear(false);
    }
  };

  const bytesToMb = value => (Number(value || 0) / 1048576).toFixed(1);
  const used = Number(usage.used_bytes || 0);
  const limit = Number(usage.limit_bytes || 300 * 1048576);
  const remaining = Math.max(0, Number(usage.remaining_bytes ?? limit - used));
  const pct = Math.min(100, limit > 0 ? used / limit * 100 : 0);
  const name = user?.name || user?.full_name || user?.email || "ARENA user";

  return (
    <div className="arena-settings-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget) onClose(); }}>
      <section className="arena-settings-modal" role="dialog" aria-modal="true" aria-labelledby="arena-settings-title">
        <header className="arena-settings-header">
          <div>
            <span className="arena-settings-kicker">WORKSPACE PREFERENCES</span>
            <h2 id="arena-settings-title">Settings</h2>
            <p>Manage your account, connections and workspace storage.</p>
          </div>
          <button className="arena-settings-close" onClick={onClose} aria-label="Close settings"><X size={19} /></button>
        </header>

        <section className="arena-settings-section">
          <div className="arena-settings-section-title"><UserRound size={17} /> Account</div>
          <div className="arena-settings-account">
            <div className="arena-settings-avatar">{String(name).slice(0, 1).toUpperCase()}</div>
            <div><strong>{name}</strong><span>{user?.email || "Signed-in ARENA account"}</span></div>
            <span className="arena-settings-plan">FREE PLAN</span>
          </div>
          <div className="arena-settings-row">
            <div><strong>Sign out</strong><span>End this ARENA session on this browser.</span></div>
            {!confirmLogout
              ? <button className="arena-settings-danger" onClick={() => setConfirmLogout(true)}><LogOut size={15} /> Sign out</button>
              : <div className="arena-settings-confirm"><button onClick={() => setConfirmLogout(false)}>Cancel</button><button className="danger" onClick={onLogout}>Confirm sign out</button></div>}
          </div>
        </section>

        <section className="arena-settings-section">
          <div className="arena-settings-section-title"><Boxes size={17} /> Module preferences</div>
          <p>Choose which optional ARENA workspaces appear in your navigation. This changes visibility only; it does not delete projects, reports, or module data.</p>
          <div className="arena-module-preferences">
            {OPTIONAL_MODULES.map(module => (
              <label className="arena-module-preference" key={module.id}>
                <span><strong>{module.label}</strong><small>{module.description}</small></span>
                <input type="checkbox" checked={moduleVisibility[module.id] !== false} onChange={event => onToggleModule(module.id, event.target.checked)} aria-label={`Show ${module.label}`} />
              </label>
            ))}
          </div>
        </section>

        <section className="arena-settings-section">
          <div className="arena-settings-section-title"><GitBranch size={17} /> Connected services</div>
          <div className="arena-settings-row">
            <div><strong>GitHub</strong><span>Disconnect GitHub from this browser session. Saved assessment snapshots remain available.</span>{githubMessage && <small className="arena-settings-message">{githubMessage}</small>}</div>
            <button className="arena-settings-secondary" disabled={githubBusy} onClick={disconnectGitHub}>{githubBusy ? "Disconnecting…" : "Disconnect"}</button>
          </div>
        </section>

        <section className="arena-settings-section">
          <div className="arena-settings-section-title"><HardDrive size={17} /> Storage & usage</div>
          <div className="arena-settings-storage-head">
            <div><strong>Free plan storage allowance</strong><span>300 MB · tracked server-side assets</span></div>
            <strong>{usage.loading ? "Loading…" : `${bytesToMb(used)} MB`} <small>/ {bytesToMb(limit)} MB</small></strong>
          </div>
          <div className="arena-settings-meter"><span style={{ width: `${pct}%` }} /></div>
          <div className="arena-settings-storage-foot">
            <span>{usage.loading ? "Refreshing workspace usage…" : `${bytesToMb(remaining)} MB remaining`}</span>
            <button onClick={refreshUsage} disabled={usage.loading}>Refresh</button>
          </div>
          {usage.error && <p className="arena-settings-message">{usage.error}</p>}
          {!usage.error && !usage.loading && (
            <div className="arena-settings-usage-breakdown">
              {Object.entries(usage.breakdown || {}).map(([kind, amount]) => (
                <div key={kind}><span>{kind.replaceAll("_", " ")}</span><strong>{bytesToMb(amount)} MB</strong></div>
              ))}
              {Object.keys(usage.breakdown || {}).length === 0 && <span>No server-side project data stored yet.</span>}
            </div>
          )}
          <p className="arena-settings-note">Usage is workspace-scoped and currently includes uploaded Security Command projects, Production Readiness projects and saved Dependency Intelligence reports. Engineering Intelligence run histories are stored as bounded database metadata and are not included in the file-storage meter. OpenVEX, Trust Center and database metadata are not counted.</p>
          <div className="arena-settings-row">
            <div><strong>Clear local workspace cache</strong><span>Removes locally cached view state only. It does not delete server assessments, OpenVEX documents or your account.</span>{clearMessage && <small className="arena-settings-message">{clearMessage}</small>}</div>
            {!confirmClear
              ? <button className="arena-settings-danger" onClick={() => setConfirmClear(true)}><Trash2 size={15} /> Clear cache</button>
              : <div className="arena-settings-confirm"><button onClick={() => setConfirmClear(false)}>Cancel</button><button className="danger" disabled={clearBusy} onClick={clearCache}>{clearBusy ? "Clearing…" : "Confirm clear"}</button></div>}
          </div>
        </section>

        <section className="arena-settings-section arena-settings-security">
          <div className="arena-settings-section-title"><ShieldCheck size={17} /> Privacy & security</div>
          <p>Workspace project and Production Readiness records are restricted to the authenticated workspace. Public Trust Center disclosures remain intentionally public when published.</p>
        </section>
        <footer className="arena-settings-footer"><span>ARENA · Workspace settings</span><button onClick={onClose}>Done</button></footer>
      </section>
    </div>
  );
}

const WORKSPACE_GUIDES = {
  security: {
    eyebrow: "SECURITY COMMAND · WORKFLOW GUIDE",
    title: "Understand the assessment before you run it.",
    description: "Security Command examines an authorized project, develops risk hypotheses, subjects proposed tests to an independent quality check, and records what the available evidence supports.",
    steps: [
      ["01 · Bring in a project", "Upload a ZIP archive or connect GitHub and select a repository snapshot. Repository assessments are tied to the selected commit."],
      ["02 · Understand the code", "The scanner and understanding stages inspect project structure, technologies, entry points, and potential attack surfaces."],
      ["03 · Prioritize and plan", "Risk prediction and supervisory selection identify candidate areas for controlled security testing."],
      ["04 · Challenge safely", "The planner and testing stages evaluate selected hypotheses within the assessment workflow. Safety checks can stop unsupported or unsafe paths."],
      ["05 · Verify the evidence", "Independent review and verification assess whether the hypothesis is grounded and what the returned evidence actually demonstrates."],
      ["06 · Review and improve", "Failure analysis, repair guidance, and retest outcomes help teams decide what to investigate or fix next."]
    ],
    note: "Important: model predictions are hypotheses, not confirmed vulnerabilities. A controlled or simulated result is not proof that a production system is secure. Only assess code you own or are authorized to test."
  },
  readiness: {
    eyebrow: "PRODUCTION READINESS · WORKFLOW GUIDE",
    title: "Review the engineering conditions around a release.",
    description: "Production Readiness is a separate codebase review focused on operational preparedness, helping teams identify areas that need validation before deployment.",
    steps: [
      ["01 · Select the project", "Provide the project ZIP that you want reviewed."],
      ["02 · Scale & performance", "Review likely bottlenecks, query patterns, concurrency, resource usage, and capacity-validation needs."],
      ["03 · Deploy & operate", "Inspect runtime setup, dependencies, environment configuration, containers, migrations, and health checks."],
      ["04 · Security & policies", "Review secrets handling, access boundaries, dependency hygiene, data protection, and auditability."],
      ["05 · Reliability & recovery", "Look for timeouts, retries, graceful failure, observability, backups, and recovery gaps."],
      ["06 · Quality & action plan", "Prioritize testing gaps, maintainability risks, technical debt, and actions the team can verify."]
    ],
    note: "This review provides engineering signals and recommended checks. It does not certify production safety, prove capacity under real traffic, or replace load testing, security testing, operational review, and human approval."
  },
  executive: {
    eyebrow: "EXECUTIVE REPORT · WORKSPACE GUIDE",
    title: "Turn completed assessments into a reviewable summary.",
    description: "Executive Reports bring available Security Command and Production Readiness findings into a structured report for engineering leads, security stakeholders, and decision-makers.",
    steps: [["01 · Choose a completed report", "Open a report generated from an available assessment."], ["02 · Review the evidence", "Check the reported scope, findings, stage outcomes, and limitations."], ["03 · Share responsibly", "Export and share only with people authorized to view the included project information."]],
    note: "Reports summarize returned assessment data; they do not add verification that was not performed by the underlying workflow."
  },
  release: {
    eyebrow: "RELEASE INTELLIGENCE · WORKSPACE GUIDE",
    title: "Understand risk signals around software delivery.",
    description: "Release Intelligence helps teams examine release-related risk and delivery signals alongside their engineering workflow.",
    steps: [["01 · Select available release context", "Open the release information available to your workspace."], ["02 · Review risk signals", "Inspect reported release concerns and supporting context."], ["03 · Plan follow-up", "Use the results to decide which checks or engineering actions should happen before release."]],
    note: "Treat the displayed signals as decision support and validate them against your team's release process."
  },
  engineering: {
    eyebrow: "ENGINEERING INTELLIGENCE · WORKSPACE GUIDE",
    title: "See how project structure and change context connect.",
    description: "Engineering Intelligence provides project mapping, change-impact context, runtime-drift signals, and incident timelines without executing the project code.",
    steps: [["01 · Open project context", "Choose an available project or assessment context."], ["02 · Explore the project map", "Understand major components and relationships represented by the available project data."], ["03 · Trace change impact", "Review areas potentially affected by a change."], ["04 · Inspect drift and incidents", "Use runtime-drift and incident timeline context to support investigation."]],
    note: "Engineering Intelligence is an analysis and visibility layer. It does not run, deploy, or modify your application."
  },
  dependency: {
    eyebrow: "DEPENDENCY INTELLIGENCE · WORKSPACE GUIDE",
    title: "Understand the dependencies your project relies on.",
    description: "Dependency Intelligence helps teams inspect dependency exposure and available reachability context to prioritize follow-up investigation.",
    steps: [["01 · Select a project assessment", "Choose an available project context."], ["02 · Inspect dependencies", "Review dependency information returned for the selected project."], ["03 · Prioritize follow-up", "Use exposure and reachability signals to decide what needs validation or remediation."]],
    note: "Dependency signals depend on the available project and package metadata. Validate version, reachability, and applicability before treating a finding as exploitable."
  },
  openvex: {
    eyebrow: "OPENVEX MANAGEMENT · WORKSPACE GUIDE",
    title: "Record vulnerability exploitability context clearly.",
    description: "OpenVEX Management helps teams create and manage vulnerability exploitability statements with explicit product and status context.",
    steps: [["01 · Open the VEX workspace", "Review existing statements or start a new record."], ["02 · Describe the product and vulnerability", "Provide the identifiers and product context required by the form."], ["03 · State the assessment status", "Record the supported exploitability status and justification."], ["04 · Review and export", "Check the statement carefully before sharing it with downstream consumers."]],
    note: "A VEX statement is an assertion that should be backed by a defensible investigation. Do not mark a vulnerability not-affected without evidence."
  },
  trust: {
    eyebrow: "TRUST CENTER · WORKSPACE GUIDE",
    title: "Present security and trust information deliberately.",
    description: "Trust Center helps an organization manage the security disclosures and supporting information it chooses to make available to external stakeholders.",
    steps: [["01 · Review trust content", "Check the disclosures and evidence prepared for publication."], ["02 · Confirm accuracy", "Ensure all statements are current, approved, and appropriate for public release."], ["03 · Publish intentionally", "Only publish information that your organization is authorized to disclose."]],
    note: "Published Trust Center information may be public. Review sensitive details and obtain the necessary approvals before publishing."
  },
  projects: {
    eyebrow: "PROJECT HUB · WORKSPACE GUIDE",
    title: "Keep your project assessment context discoverable.",
    description: "Project Hub provides a place to revisit project sources and related workspace context made available to ARENA.",
    steps: [["01 · Browse saved projects", "Find project records associated with your workspace."], ["02 · Open related intelligence", "Move from a project into supported engineering or dependency views."], ["03 · Continue the investigation", "Use the saved context to continue reviewing rather than starting from scratch."]],
    note: "The available project views depend on the records and integrations already connected to your workspace."
  },
  copilot: {
    eyebrow: "PROJECT COPILOT · WORKSPACE GUIDE",
    title: "Ask focused questions about your project context.",
    description: "Project Copilot provides read-only AI engineering assistance using the project context made available to it.",
    steps: [["01 · Select project context", "Choose the project you want to ask about."], ["02 · Ask a focused question", "Ask about architecture, implementation, or the available project evidence."], ["03 · Validate the response", "Use source context and engineering judgment to confirm important conclusions."]],
    note: "Copilot is read-only assistance. It does not execute commands or change your repository."
  }
};

function WorkspaceGuide({ product }) {
  const [expanded, setExpanded] = useState(true);
  const guide = WORKSPACE_GUIDES[product];
  if (!guide) return null;
  return (
    <section className={`arena-workspace-guide ${expanded ? "is-expanded" : ""}`} aria-label={`${guide.eyebrow} information`}>
      <div className="arena-workspace-guide-head">
        <div className="arena-workspace-guide-icon"><Info size={19} /></div>
        <div className="arena-workspace-guide-intro">
          <span>{guide.eyebrow}</span>
          <h2>{guide.title}</h2>
          <p>{guide.description}</p>
        </div>
        <button type="button" className="arena-workspace-guide-toggle" onClick={() => setExpanded((value) => !value)} aria-expanded={expanded}>
          {expanded ? "Hide guide" : "How it works"} <ChevronDown size={16} />
        </button>
      </div>
      {expanded && (
        <div className="arena-workspace-guide-details">
          <div className="arena-workspace-guide-steps">
            {guide.steps.map(([title, description]) => (
              <article key={title}><strong>{title}</strong><p>{description}</p></article>
            ))}
          </div>
          <p className="arena-workspace-guide-note"><ShieldAlert size={15} /><span>{guide.note}</span></p>
        </div>
      )}
    </section>
  );
}

function ArenaWorkspace() {
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [isNavOpen, setIsNavOpen] = useState(false);
  const [moduleVisibility, setModuleVisibility] = useState(readModuleVisibility);
  const toggleModule = (moduleId, enabled) => {
    setModuleVisibility(current => {
      const next = { ...current, [moduleId]: Boolean(enabled) };
      try { localStorage.setItem(moduleVisibilityKey(), JSON.stringify(next)); } catch { /* Keep the selection active for this session. */ }
      return next;
    });
    if (!enabled && activeProduct === moduleId) switchProduct("security");
  };

  const [activeProduct, setActiveProduct] = useState(() => {
    const saved = readStoredJson("arena.active.product.v1", "security");
    const visibility = readModuleVisibility();
    return ["security", "readiness", "executive", "release", "engineering", "openvex", "dependency", "trust", "projects", "copilot"].includes(saved)
      && visibility[saved] !== false
      ? saved
      : "security";
  });

  const [executiveReportCount, setExecutiveReportCount] = useState(0);
  const [transitionTarget, setTransitionTarget] = useState(null);

  useEffect(() => {
    if (!transitionTarget) return undefined;
    const timer = window.setTimeout(() => {
      setActiveProduct(transitionTarget);
      setIsNavOpen(false);
      writeStoredJson("arena.active.product.v1", transitionTarget);
      setTransitionTarget(null);
    }, 1650);
    return () => window.clearTimeout(timer);
  }, [transitionTarget]);

  useEffect(() => {
    let active = true;
    const refreshExecutiveAvailability = async () => {
      try {
        const response = await arenaAuthenticatedFetch(`${API_URL}/arena/executive-report/available`);
        if (!response.ok) return;
        const payload = await response.json();
        if (active) setExecutiveReportCount(Number(payload.count || 0));
      } catch {
        // Keep the report navigation disabled until the authenticated API confirms availability.
      }
    };
    refreshExecutiveAvailability();
    const interval = window.setInterval(refreshExecutiveAvailability, 5000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, []);

  const switchProduct = (product) => {
    setActiveProduct(product);
    setIsNavOpen(false);
    writeStoredJson("arena.active.product.v1", product);
  };

  const beginReadinessTransition = () => {
    if (transitionTarget) return;
    setTransitionTarget("readiness");
  };

  return (
    <div className="arena-product-shell">
      <nav className="arena-product-nav" aria-label="ARENA products">
        <div className="arena-product-nav-main">
          <div className="arena-product-brand">
            <span className="arena-product-mark"><Shield size={19} /></span>
            <span><strong>ARENA</strong><small>ENGINEERING INTELLIGENCE</small></span>
          </div>
          <button type="button" className="arena-mobile-menu-toggle"
            aria-label={isNavOpen ? "Close navigation" : "Open navigation"}
            aria-expanded={isNavOpen} aria-controls="arena-product-navigation"
            onClick={() => setIsNavOpen((open) => !open)}>
            {isNavOpen ? <X size={19} /> : <Menu size={19} />}
            <span>{isNavOpen ? "Close" : "Menu"}</span>
          </button>
          <div className="arena-nav-settings">
            <button type="button" onClick={() => { setIsNavOpen(false); setSettingsOpen(true); }}>
              <Settings size={17} /><span>Settings</span>
            </button>
          </div>
        </div>

        <div id="arena-product-navigation" className={`arena-product-nav-content ${isNavOpen ? "is-open" : ""}`}>
          <div className="arena-product-switcher">
            <button type="button" className={`arena-product-link ${activeProduct === "security" ? "is-active" : ""}`} title="Assess project security, inspect evidence, and review remediation guidance." onClick={() => switchProduct("security")}>
              <ShieldCheck size={16} /><span>Security Command</span>
            </button>
            <button type="button" className={`arena-product-link ${activeProduct === "readiness" ? "is-active" : ""}`} title="Review scale, performance, deployment, reliability, and engineering readiness." onClick={() => activeProduct === "security" ? beginReadinessTransition() : switchProduct("readiness")}>
              <Gauge size={16} /><span>Production Readiness</span>
            </button>
            {moduleVisibility.executive && <button type="button" className={`arena-product-link ${activeProduct === "executive" ? "is-active" : ""}`} onClick={() => switchProduct("executive")} disabled={executiveReportCount === 0}
              title={executiveReportCount === 0 ? "Complete a Security Command or Production Readiness assessment to unlock reports." : "Open completed Executive Security Reports"}>
              <ClipboardCheck size={16} /><span>Executive Report</span>
              {executiveReportCount > 0 && <small className="arena-report-count">{executiveReportCount}</small>}
            </button>}
          </div>

          {moduleVisibility.projects && <div className="arena-product-switcher">
            <button type="button" className={`arena-product-link ${activeProduct === "projects" ? "is-active" : ""}`} onClick={() => switchProduct("projects")}>
              <FolderGit2 size={16} /><span>Project Hub</span>
            </button>
          </div>}

          {(moduleVisibility.release || moduleVisibility.engineering || moduleVisibility.dependency || moduleVisibility.openvex || moduleVisibility.trust) && <div className="arena-product-switcher arena-architecture-switcher">
            {(moduleVisibility.release || moduleVisibility.engineering || moduleVisibility.dependency || moduleVisibility.openvex) && <details className={`arena-architecture-menu ${["release", "engineering", "dependency", "openvex"].includes(activeProduct) ? "has-active" : ""}`}>
              <summary className="arena-architecture-trigger" aria-label="Open Architectural Intelligence modules">
                <Boxes size={16} /><span>Architectural Intelligence</span><ChevronRight className="arena-architecture-chevron" size={14} />
                {["release", "engineering", "dependency", "openvex"].includes(activeProduct) && <i aria-hidden="true" />}
              </summary>
              <div className="arena-architecture-dropdown" role="group" aria-label="Architectural Intelligence modules">
                {moduleVisibility.release && <button type="button" className={`arena-architecture-option ${activeProduct === "release" ? "is-active" : ""}`} onClick={(event) => { event.currentTarget.closest("details")?.removeAttribute("open"); switchProduct("release"); }}><Crown size={17}/><span><strong>Release Intelligence</strong><small>Release risk and delivery insights</small></span>{activeProduct === "release" && <Check size={15}/>}</button>}
                {moduleVisibility.engineering && <button type="button" className={`arena-architecture-option ${activeProduct === "engineering" ? "is-active" : ""}`} onClick={(event) => { event.currentTarget.closest("details")?.removeAttribute("open"); switchProduct("engineering"); }}><Workflow size={17}/><span><strong>Engineering Intelligence</strong><small>Runtime drift and change analysis</small></span>{activeProduct === "engineering" && <Check size={15}/>}</button>}
                {moduleVisibility.dependency && <button type="button" className={`arena-architecture-option ${activeProduct === "dependency" ? "is-active" : ""}`} onClick={(event) => { event.currentTarget.closest("details")?.removeAttribute("open"); switchProduct("dependency"); }}><ShieldCheck size={17}/><span><strong>Dependency Intelligence</strong><small>Exposure and reachability analysis</small></span>{activeProduct === "dependency" && <Check size={15}/>}</button>}
                {moduleVisibility.openvex && <button type="button" className={`arena-architecture-option ${activeProduct === "openvex" ? "is-active" : ""}`} onClick={(event) => { event.currentTarget.closest("details")?.removeAttribute("open"); switchProduct("openvex"); }}><FileJson2 size={17}/><span><strong>OpenVEX Management</strong><small>Exploitability statements</small></span>{activeProduct === "openvex" && <Check size={15}/>}</button>}
              </div>
            </details>}
            {moduleVisibility.trust && <button type="button" className={`arena-product-link ${activeProduct === "trust" ? "is-active" : ""}`} onClick={() => switchProduct("trust")}><Globe2 size={16}/><span>Trust Center</span></button>}
          </div>}
        </div>
      </nav>

      <WorkspaceGuide key={activeProduct} product={activeProduct} />
      <div style={{ display: activeProduct === "security" ? "block" : "none" }} aria-hidden={activeProduct !== "security"}>
        <SecurityCommandCenter onOpenReadiness={beginReadinessTransition} />
      </div>
      <div style={{ display: activeProduct === "readiness" ? "block" : "none" }} aria-hidden={activeProduct !== "readiness"}>
        <ProductionReadinessCenter />
      </div>
      {activeProduct === "executive" && <ExecutiveSecurityReport />}
      {activeProduct === "release" && <ReleaseIntelligence />}
      {activeProduct === "engineering" && <EngineeringIntelligence />}
      {activeProduct === "dependency" && <DependencyIntelligence />}
      {activeProduct === "openvex" && <OpenVexManager />}
      {activeProduct === "trust" && <TrustCenterManager />}
      {activeProduct === "projects" && <ProjectHub onOpenCopilot={(project) => { window.localStorage.setItem("arena.copilot.project", JSON.stringify(project)); switchProduct("copilot"); }} onOpenDependency={(project) => { try { localStorage.setItem("arena.dependency.selected.assessment", project.assessment_id); } catch { /* Continue with the current in-memory selection. */ } switchProduct("dependency"); }} />}
      {activeProduct === "copilot" && <ProjectCopilot initialProject={readStoredJson("arena.copilot.project", null)} />}
      {moduleVisibility.copilot && <ArenaAIFloat onOpen={() => switchProduct("copilot")} />}

      {transitionTarget === "readiness" && (
        <div className="arena-universe-transition" role="status" aria-live="polite">
          <div className="arena-transition-starfield" />
          <div className="arena-transition-gate"><span /><span /><span /><i /></div>
          <div className="arena-transition-copy">
            <span>ARENA · WORKSPACE TRANSITION</span>
            <h2>From security evidence<br /><em>to operational readiness.</em></h2>
            <p>Opening Production Readiness</p>
          </div>
          <div className="arena-transition-progress"><span /></div>
        </div>
      )}
      {settingsOpen && (
        <ArenaSettingsModal
          onClose={() => setSettingsOpen(false)}
          moduleVisibility={moduleVisibility}
          onToggleModule={toggleModule}
          onLogout={() => {
            sessionStorage.removeItem("arena.auth.token");
            sessionStorage.removeItem("arena.auth.user");
            window.location.reload();
          }}
        />
      )}
    </div>
  );
}

const readinessSections = [
  { id: "overview", label: "Readiness overview", icon: LayoutDashboard, eyebrow: "RELEASE DECISION", title: "Know what stands between your code and production.", description: "A reason-led engineering review that explains what could fail, why it matters, and what to fix first." },
  { id: "scale", label: "Scale & performance", icon: Gauge, eyebrow: "CAPACITY & THROUGHPUT", title: "Will it hold up under real-world load?", description: "Inspect likely bottlenecks, query patterns, concurrency, resource usage, and the tests needed to validate capacity." },
  { id: "deploy", label: "Deploy & operate", icon: Rocket, eyebrow: "RELEASE ENGINEERING", title: "Find deployment friction before release day.", description: "Review runtime setup, dependencies, environment configuration, container files, migrations, and health checks." },
  { id: "security", label: "Security & policies", icon: ShieldCheck, eyebrow: "GUARDRAILS & GOVERNANCE", title: "Turn security expectations into actionable controls.", description: "Review secrets handling, access boundaries, dependency hygiene, data protection, auditability, and response readiness." },
  { id: "reliability", label: "Reliability & recovery", icon: HeartPulse, eyebrow: "FAILURE READINESS", title: "Understand how the system behaves when things go wrong.", description: "Look for timeouts, retries, graceful failure, observability, backup plans, recovery gaps, and fragile dependencies." },
  { id: "quality", label: "Quality & action plan", icon: ClipboardCheck, eyebrow: "ENGINEERING CONFIDENCE", title: "Turn findings into a practical release plan.", description: "Prioritize testing gaps, maintainability risks, technical debt, and specific actions the team can verify." },
];

function ProductionReadinessCenter() {
  const initialReadiness = readStoredJson(READINESS_STATE_KEY, {}) || {};
  const [selectedFile, setSelectedFile] = useState(null);
  const [activeSection, setActiveSection] = useState(initialReadiness.activeSection || "overview");
  const [dragging, setDragging] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState(initialReadiness.interrupted ? "A readiness review was in progress when this page was reloaded. Your ZIP is restored; run the review again to continue. The previous in-flight request cannot be resumed by the browser." : "");
  const [report, setReport] = useState(initialReadiness.report || null);
  const [expandedFinding, setExpandedFinding] = useState(null);
  const [activeCodeFinding, setActiveCodeFinding] = useState(null);
  const [sourcePreview, setSourcePreview] = useState(null);
  const [sourceLoading, setSourceLoading] = useState(false);
  const [fixProposal, setFixProposal] = useState(null);
  const [fixModalOpen, setFixModalOpen] = useState(false);
  const [fixApplying, setFixApplying] = useState(false);
  const [fixError, setFixError] = useState("");
  const [fixResult, setFixResult] = useState(null);
  const readinessHydratedRef = useRef(false);
  const fileInputRef = useRef(null);
  const codeIntelligenceRef = useRef(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const saved = readStoredJson(READINESS_STATE_KEY, {}) || {};
      const file = await loadWorkspaceFile("readiness-selected-zip");
      if (cancelled) return;
      setSelectedFile(file);
      if (saved.report) setReport(saved.report);
      if (saved.activeSection) setActiveSection(saved.activeSection);
      readinessHydratedRef.current = true;
      if (saved.jobId && !saved.report) {
        setRunning(true);
        setError("");
        try {
          const restoredReport = await pollReadinessJob(saved.jobId);
          if (cancelled) return;
          if (restoredReport) {
            setReport(restoredReport);
            writeStoredJson(READINESS_STATE_KEY, {
              ...(readStoredJson(READINESS_STATE_KEY, {}) || {}),
              jobId: saved.jobId,
              report: restoredReport,
              interrupted: false,
              activeSection: saved.activeSection || "overview",
              completedAt: new Date().toISOString(),
            });
          }
        } catch (restoreError) {
          if (!cancelled) {
            setError(restoreError.message || "Could not reconnect to the saved readiness review.");
            const latest = readStoredJson(READINESS_STATE_KEY, {}) || {};
            writeStoredJson(READINESS_STATE_KEY, { ...latest, interrupted: false });
          }
        } finally {
          if (!cancelled) setRunning(false);
        }
      } else if (saved.interrupted && !saved.report) {
        setError("A readiness review was interrupted before a job ID was saved. Your ZIP is restored; run the review again.");
        writeStoredJson(READINESS_STATE_KEY, { ...saved, interrupted: false });
      }
    })();
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    if (!readinessHydratedRef.current) return;
    const saved = readStoredJson(READINESS_STATE_KEY, {}) || {};
    writeStoredJson(READINESS_STATE_KEY, {
      ...saved,
      activeSection,
      report,
      interrupted: running,
      selectedFileName: selectedFile?.name || saved.selectedFileName || null,
    });
  }, [activeSection, report, running, selectedFile]);

  // When a user requests source inspection, move the inspector into view after it mounts.
  useEffect(() => {
    if (!activeCodeFinding) return;
    const frame = requestAnimationFrame(() => {
      codeIntelligenceRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
    return () => cancelAnimationFrame(frame);
  }, [activeCodeFinding]);
  const section = readinessSections.find((item) => item.id === activeSection) || readinessSections[0];
  const SectionIcon = section.icon;

  const chooseFile = (file) => {
    setError("");
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".zip")) {
      setSelectedFile(null);
      setError("Choose a ZIP archive containing the project source code.");
      return;
    }
    setSelectedFile(file);
    saveWorkspaceFile("readiness-selected-zip", file).catch((storageError) => {
      console.warn("Could not persist selected readiness ZIP.", storageError);
    });
    setReport(null);
    writeStoredJson(READINESS_STATE_KEY, {
      ...(readStoredJson(READINESS_STATE_KEY, {}) || {}),
      report: null,
      activeSection,
      interrupted: false,
      source: null,
      selectedFileName: file.name,
    });
  };

  const runAssessment = async () => {
    if (!selectedFile || running) return;
    setRunning(true);
    setError("");
    setReport(null);
    try {
      const body = new FormData();
      body.append("file", selectedFile);
      const response = await arenaAuthenticatedFetch(`${API_URL}/arena/production-readiness/assess`, { method: "POST", body });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        if (response.status === 404 || response.status === 405) {
          throw new Error("The Production Readiness route is missing. Install the updated main.py and restart ARENA. The Security Command Center is separate and unchanged.");
        }
        throw new Error(payload.detail || payload.message || `Assessment request failed (${response.status}).`);
      }

      if (payload.assessment_id && String(payload.status || "").toUpperCase() === "RUNNING") {
        writeStoredJson(READINESS_STATE_KEY, {
          ...(readStoredJson(READINESS_STATE_KEY, {}) || {}),
          jobId: payload.assessment_id,
          report: null,
          activeSection,
          interrupted: false,
          source: null,
          selectedFileName: selectedFile?.name || null,
          startedAt: new Date().toISOString(),
        });
        const completedReport = await pollReadinessJob(payload.assessment_id);
        if (!completedReport) throw new Error("The review finished without a report. Retry the assessment.");
        // Keep the persistent job ID independently of report shape; source routes require it.
        writeStoredJson(READINESS_STATE_KEY, {
          ...(readStoredJson(READINESS_STATE_KEY, {}) || {}),
          jobId: payload.assessment_id,
          report: completedReport,
          activeSection,
          interrupted: false,
          source: null,
          selectedFileName: selectedFile?.name || null,
          completedAt: new Date().toISOString(),
        });
        setReport(completedReport);
      } else {
        // Backward compatibility with an older server returning the report directly.
        writeStoredJson(READINESS_STATE_KEY, {
          ...(readStoredJson(READINESS_STATE_KEY, {}) || {}),
          report: payload,
          activeSection,
          interrupted: false,
          selectedFileName: selectedFile?.name || null,
          completedAt: new Date().toISOString(),
        });
        setReport(payload);
      }
    } catch (err) {
      setError(err.message || "Could not run the readiness assessment. Check that the ARENA API is running.");
    } finally {
      setRunning(false);
    }
  };

  const handleGitHubAssessmentStarted = async (payload, source) => {
    const assessmentId = payload?.assessment_id;
    if (!assessmentId) {
      throw new Error("GitHub did not return a saved Production Readiness assessment ID.");
    }

    const githubSource = {
      ...(source || {}),
      assessment_id: assessmentId,
      started_at: new Date().toISOString(),
    };
    setRunning(true);
    setError("");
    setReport(null);
    writeStoredJson(READINESS_STATE_KEY, {
      ...(readStoredJson(READINESS_STATE_KEY, {}) || {}),
      jobId: assessmentId,
      report: null,
      activeSection,
      interrupted: false,
      source: githubSource,
      selectedFileName: null,
      startedAt: new Date().toISOString(),
    });

    try {
      const completedReport = await pollReadinessJob(assessmentId);
      if (!completedReport) {
        throw new Error("The GitHub readiness review finished without a report.");
      }
      setReport(completedReport);
      writeStoredJson(READINESS_STATE_KEY, {
        ...(readStoredJson(READINESS_STATE_KEY, {}) || {}),
        jobId: assessmentId,
        report: completedReport,
        activeSection,
        interrupted: false,
        source: githubSource,
        selectedFileName: null,
        completedAt: new Date().toISOString(),
      });
    } catch (err) {
      setError(err.message || "Could not complete the GitHub readiness review.");
      throw err;
    } finally {
      setRunning(false);
    }
  };

  const readinessState = readStoredJson(READINESS_STATE_KEY, {}) || {};
  const readinessAssessmentId = readinessState.jobId || null;
  const readinessSource = readinessState.source || null;
  const isGitHubReadiness = String(readinessSource?.type || "").toLowerCase() === "github";

  const inspectFindingSource = async (finding) => {
    setActiveCodeFinding(finding);
    setSourcePreview(null);
    setFixProposal(null);
    setFixResult(null);
    setFixError("");
    setSourceLoading(true);
    try {
      if (!readinessAssessmentId) throw new Error("This report is not linked to a saved readiness assessment, so ARENA cannot safely resolve source files. Run a new review after confirming the updated backend is running.");
      const query = new URLSearchParams({ finding_id: String(finding.id || ""), finding_title: String(finding.title || finding.name || finding.message || "") });
      const response = await arenaAuthenticatedFetch(`${API_URL}/arena/production-readiness/assessments/${encodeURIComponent(readinessAssessmentId)}/source?${query}`);
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.detail || `Source inspection failed (${response.status}).`);
      setSourcePreview(payload);
    } catch (err) {
      setFixError(err.message || "Could not inspect source.");
    } finally {
      setSourceLoading(false);
    }
  };

  const prepareControlledFix = async () => {
    setFixError("");
    setFixProposal(null);
    try {
      if (!readinessAssessmentId || !activeCodeFinding) throw new Error("Select a finding from a completed assessment first.");
      const response = await arenaAuthenticatedFetch(`${API_URL}/arena/production-readiness/assessments/${encodeURIComponent(readinessAssessmentId)}/fix-proposals`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ finding_id: String(activeCodeFinding.id || "") }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.detail || `Could not prepare a safe fix (${response.status}).`);
      setFixProposal(payload);
      setFixModalOpen(true);
    } catch (err) {
      setFixError(err.message || "No safe patch could be prepared.");
    }
  };

  const applyApprovedFix = async () => {
    if (!fixProposal || !readinessAssessmentId || fixApplying) return;
    setFixApplying(true);
    setFixError("");
    try {
      const response = await arenaAuthenticatedFetch(`${API_URL}/arena/production-readiness/assessments/${encodeURIComponent(readinessAssessmentId)}/fix-proposals/${encodeURIComponent(fixProposal.proposal_id)}/apply`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ accepted: true }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.detail || `Could not apply the approved fix (${response.status}).`);
      setFixResult(payload);
      setFixModalOpen(false);
    } catch (err) {
      setFixError(err.message || "The approved patch could not be applied.");
    } finally {
      setFixApplying(false);
    }
  };

  const downloadApprovedFix = async () => {
    if (!fixResult?.download_url) return;
    try {
      const response = await arenaAuthenticatedFetch(`${API_URL}${fixResult.download_url}`);
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || `Download failed (${response.status}).`);
      }
      const blob = await response.blob();
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = "arena-approved-patch.zip";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(objectUrl);
    } catch (error) {
      setFixError(error.message || "Could not download the approved patch.");
    }
  };

  const findings = Array.isArray(report?.findings) ? report.findings : [];
  const recommendation = report?.release_recommendation || report?.recommendation || null;
  const categoryResults = report?.categories && typeof report.categories === "object" ? report.categories : {};
  const sectionResult = categoryResults[activeSection] || categoryResults[section.label] || null;

  return (
    <div className="readiness-shell">
      <aside className="readiness-sidebar">
        <div className="readiness-sidebar-heading"><span className="readiness-sidebar-icon"><Boxes size={17} /></span><div><strong>PRODUCTION</strong><small>READINESS CENTER</small></div></div>
        <div className="readiness-side-label">WORKSPACES</div>
        <div className="readiness-side-items">
          {readinessSections.map((item) => {
            const Icon = item.icon;
            return <button key={item.id} className={`readiness-side-item ${activeSection === item.id ? "selected" : ""}`} onClick={() => setActiveSection(item.id)}><Icon size={17} /><span>{item.label}</span><ChevronRight size={14} className="readiness-side-chevron" /></button>;
          })}
        </div>
        <div className="readiness-sidebar-note"><ShieldCheck size={16} /><div><strong>Evidence over assumptions</strong><p>Findings should explain their source, impact, and validation status. Unknowns stay visible.</p></div></div>
        <div className="readiness-sidebar-footer"><span className="arena-nav-live-dot" /> INDEPENDENT ENGINEERING REVIEW</div>
      </aside>

      <main className="readiness-main">
        <header className="readiness-topline"><div><span>ARENA</span><ChevronRight size={13} /><span>ENGINEERING INTELLIGENCE</span><ChevronRight size={13} /><strong>PRODUCTION READINESS</strong></div><span className="readiness-private-label"><LockKeyhole size={13} /> SOURCE-LED REVIEW</span></header>
        <section className="readiness-hero">
          <div className="readiness-hero-copy"><div className="readiness-eyebrow"><span /> {section.eyebrow}</div><h1>{section.title}</h1><p>{section.description}</p><div className="readiness-hero-tags"><span><CheckCircle size={14} /> Evidence-linked findings</span><span><CheckCircle size={14} /> Clear next steps</span><span><CheckCircle size={14} /> No vanity scores</span></div></div>
          <div className="readiness-hero-art" aria-hidden="true"><div className="readiness-orbit orbit-one"/><div className="readiness-orbit orbit-two"/><div className="readiness-orbit orbit-three"/><div className="readiness-core"><Gauge size={34}/></div><span className="orbit-node node-a"><ShieldCheck size={15}/></span><span className="orbit-node node-b"><Activity size={15}/></span><span className="orbit-node node-c"><Rocket size={15}/></span></div>
        </section>

        <section className="readiness-upload-panel">
          <div className="readiness-upload-heading"><div><div className="readiness-section-kicker">START A NEW REVIEW</div><h2>Assess a codebase</h2><p>Upload a project ZIP to inspect production risks across the engineering lifecycle.</p></div><div className="readiness-upload-step"><span>01</span><small>PROJECT SOURCE</small></div></div>
          <div className={`readiness-dropzone ${dragging ? "dragging" : ""} ${selectedFile ? "has-file" : ""}`} onDragOver={(e) => { e.preventDefault(); setDragging(true); }} onDragLeave={() => setDragging(false)} onDrop={(e) => { e.preventDefault(); setDragging(false); chooseFile(e.dataTransfer.files?.[0]); }} onClick={() => fileInputRef.current?.click()} role="button" tabIndex={0} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInputRef.current?.click(); } }}>
            <input ref={fileInputRef} type="file" accept=".zip,application/zip" hidden onChange={(e) => { chooseFile(e.target.files?.[0]); e.target.value = ""; }} />
            <div className="readiness-upload-icon"><UploadCloud size={24}/></div>
            {selectedFile ? <><strong>{selectedFile.name}</strong><span>{formatFileSize(selectedFile.size)} · Ready to submit</span></> : <><strong>Drop your project archive here</strong><span>or click to browse files · ZIP format</span></>}
            <small>Source code is reviewed for engineering readiness; no code changes are applied.</small>
          </div>
          {error && <div className="readiness-error"><AlertTriangle size={17}/><span>{error}</span></div>}
          <div className="readiness-upload-actions"><div className="readiness-upload-assurance"><LockKeyhole size={15}/><span>Assessment is advisory. Validate critical risks in a representative environment.</span></div><button className="readiness-run-button" disabled={!selectedFile || running} onClick={runAssessment}>{running ? <><Loader2 size={17} className="spin"/> Reviewing codebase…</> : <>Run readiness review <ArrowRight size={17}/></>}</button></div>
        </section>

        <GitHubSourcePanel
          center="readiness"
          disabled={running}
          onAssessmentStarted={handleGitHubAssessmentStarted}
        />

        <section className="readiness-workspace-grid">
          <div className="readiness-section-panel"><div className="readiness-panel-heading"><div><div className="readiness-section-kicker">REVIEW WORKSPACES</div><h2>What will be examined</h2></div><span className="readiness-count">06 AREAS</span></div><div className="readiness-category-grid">{readinessSections.slice(1).map((item, index) => { const Icon = item.icon; const result = categoryResults[item.id] || categoryResults[item.label]; return <button key={item.id} className={`readiness-category-card ${activeSection === item.id ? "focused" : ""}`} onClick={() => setActiveSection(item.id)}><div className={`readiness-category-icon category-${item.id}`}><Icon size={19}/></div><div className="readiness-category-title-row"><strong>{item.label}</strong><ChevronRight size={15}/></div><p>{item.description}</p><div className="readiness-category-foot"><span>{result ? "Results available" : "Awaiting assessment"}</span><span className="readiness-category-status">{result ? "REVIEW" : "READY"}</span></div></button>; })}</div></div>
          <div className="readiness-section-panel readiness-decision-panel"><div className="readiness-panel-heading"><div><div className="readiness-section-kicker">RELEASE GUIDANCE</div><h2>Decision with reasons</h2></div><span className="readiness-decision-icon"><ClipboardCheck size={19}/></span></div>{report ? <><div className="readiness-decision-state"><span className="readiness-state-dot"/><div><strong>{typeof recommendation === "string" ? recommendation : recommendation?.status || "Review completed"}</strong><p>{recommendation?.reason || report?.summary || "Review the findings and validation status before making a release decision."}</p></div></div><div className="readiness-decision-metrics"><div><strong>{findings.filter((f) => /critical/i.test(f.severity || f.priority || "")).length}</strong><span>Critical</span></div><div><strong>{findings.filter((f) => /high/i.test(f.severity || f.priority || "")).length}</strong><span>High priority</span></div><div><strong>{findings.length}</strong><span>Total findings</span></div></div></> : <div className="readiness-decision-empty"><div className="readiness-empty-orbit"><FileCode2 size={23}/></div><strong>Your release decision needs evidence.</strong><p>Run a review to see concrete blockers, potential risks, and areas where more testing is required. We won't invent a score or label an untested system production-ready.</p><div className="readiness-empty-points"><span><CheckCircle size={14}/> Reasons, not vanity metrics</span><span><CheckCircle size={14}/> Missing evidence stays visible</span><span><CheckCircle size={14}/> Fixes prioritized by impact</span></div></div>}</div>
        </section>

        {report && <section className="readiness-section-panel readiness-findings-panel"><div className="readiness-panel-heading"><div><div className="readiness-section-kicker">ASSESSMENT OUTPUT</div><h2>{sectionResult?.title || (activeSection === "overview" ? "Findings & recommended actions" : section.label)}</h2><p>{report?.project?.name || report?.project_name || selectedFile?.name || "Reviewed codebase"}</p></div><span className="readiness-count">{findings.length} FINDINGS</span></div>{sectionResult?.summary && <p className="readiness-result-summary">{sectionResult.summary}</p>}{findings.length ? <div className="readiness-findings-list">{findings.filter((f) => activeSection === "overview" || !f.category || String(f.category).toLowerCase().includes(activeSection) || String(f.category).toLowerCase().includes(section.label.toLowerCase().split(" ")[0])).map((finding, index) => <article className="readiness-finding" key={finding.id || `${finding.title || finding.name || "finding"}-${index}`}><button className="readiness-finding-head" onClick={() => setExpandedFinding(expandedFinding === index ? null : index)}><span className={`readiness-severity severity-${String(finding.severity || finding.priority || "info").toLowerCase()}`}>{finding.severity || finding.priority || "REVIEW"}</span><span className="readiness-finding-title">{finding.title || finding.name || finding.message || "Engineering observation"}<small>{finding.category || "General readiness"}{finding.file ? ` · ${finding.file}${finding.line ? `:${finding.line}` : ""}` : ""}</small></span><ChevronRight size={17} className={expandedFinding === index ? "finding-open" : ""}/></button>{expandedFinding === index && <div className="readiness-finding-details"><div><strong>Why it matters</strong><p>{finding.impact || finding.why_it_matters || finding.description || "Review the supporting evidence and determine the impact in your deployment context."}</p></div>{(finding.evidence || finding.source_reference || finding.file) && <div><strong>Evidence</strong><code>{typeof finding.evidence === "string" ? finding.evidence : finding.source_reference || finding.file}</code></div>}<div><strong>Recommended action</strong><p>{finding.recommendation || finding.recommended_action || finding.remediation || "Investigate the finding and validate the fix with a targeted test."}</p></div><span className="readiness-validation-note">Status: {finding.status || "Requires validation"}</span><div className="readiness-code-actions"><button className="readiness-code-button" onClick={(event) => { event.stopPropagation(); inspectFindingSource(finding); }}><FileCode2 size={15}/> Inspect source lines <ArrowRight size={14}/></button></div></div>}</article>)}</div> : <div className="readiness-no-findings"><CheckCircle size={19}/><div><strong>No findings returned for this view</strong><p>This is not proof that the category is risk-free. Check the assessment coverage and any unavailable evidence.</p></div></div>}</section>}

        {report && activeCodeFinding && <section ref={codeIntelligenceRef} className="readiness-section-panel readiness-code-intelligence" id="readiness-code-intelligence" tabIndex={-1}>
          <div className="readiness-panel-heading"><div><div className="readiness-section-kicker">SOURCE INSPECTOR</div><h2>Production Code Intelligence</h2><p>Source-grounded diagnostics with consent-gated patch proposals. Uploaded files are never edited in place.</p></div><span className="readiness-code-live"><span/> SOURCE VIEW</span></div>
          <div className="readiness-code-layout">
            <div className="readiness-code-editor">
              <div className="readiness-code-toolbar"><span className="readiness-code-file-dot"/><strong>{sourcePreview?.source?.file || activeCodeFinding.file || "No exact source location"}</strong><span className="readiness-code-toolbar-spacer"/><span>READ ONLY</span></div>
              {sourceLoading ? <div className="readiness-code-empty"><Loader2 className="spin" size={20}/> Loading source evidence…</div> : sourcePreview?.source?.lines ? <div className="readiness-code-lines">{sourcePreview.source.lines.map((line) => <div key={line.line} className={`readiness-code-line ${line.is_target ? "line-target" : ""}`}><span className="readiness-code-line-number">{String(line.line).padStart(3,"0")}</span><code>{line.text || " "}</code>{line.is_target && <span className="readiness-line-marker">ISSUE</span>}</div>)}</div> : sourcePreview?.source_available === false ? <div className="readiness-code-empty readiness-source-unavailable"><ShieldAlert size={22}/><strong>No exact source location was identified</strong><span>{sourcePreview.reason || "This is an architecture-level observation, not a line-specific code diagnostic."}</span><small>ARENA will not guess a file, line number, or code change. Review the recommended action below and locate the relevant implementation manually.</small></div> : fixError ? <div className="readiness-code-empty readiness-source-unavailable"><AlertTriangle size={21}/><strong>Source inspection could not be completed</strong><span>{fixError}</span></div> : <div className="readiness-code-empty"><FileCode2 size={20}/><span>Choose “Inspect source lines” on a finding to load its exact source window.</span></div>}
              <div className="readiness-code-editor-footer"><LockKeyhole size={13}/> Read-only source preview · exact path validation · secret-line redaction</div>
            </div>
            <div className="readiness-code-diagnostics"><div className="readiness-diagnostic-heading"><ShieldAlert size={17}/><span>DIAGNOSTIC</span><span className={`readiness-severity severity-${String(activeCodeFinding.severity || "info").toLowerCase()}`}>{activeCodeFinding.severity || "REVIEW"}</span></div><h3>{activeCodeFinding.title || "Engineering observation"}</h3><p>{activeCodeFinding.impact || "Review the source evidence and assess the impact in your deployment context."}</p><div className={`readiness-diagnostic-path ${sourcePreview?.source_available === false ? "is-unavailable" : ""}`}><FileCode2 size={14}/><span>{sourcePreview?.source?.file ? `${sourcePreview.source.file}${sourcePreview.source.line ? `:${sourcePreview.source.line}` : ""}` : activeCodeFinding.file ? `${activeCodeFinding.file}${activeCodeFinding.line ? `:${activeCodeFinding.line}` : ""}` : "Architecture-level observation · no exact source location"}</span></div><div className="readiness-diagnostic-recommendation"><strong>Recommended action</strong><p>{activeCodeFinding.recommendation || "Investigate and validate the issue with a targeted test."}</p></div>{sourcePreview?.fix_available ? <button className="readiness-code-fix-button" onClick={prepareControlledFix}><Sparkles size={16}/> Prepare controlled fix <ArrowRight size={15}/></button> : <button className="readiness-code-fix-button is-disabled" disabled={!sourcePreview || sourceLoading}><LockKeyhole size={15}/> {sourcePreview ? "No safe automatic patch" : "Inspect source to evaluate fixes"}</button>}
              <small className="readiness-code-safety-note">ARENA only proposes deterministic edits it can justify. Findings without a source path and line remain advisory; context-dependent changes stay manual.</small>
            </div>
          </div>
          {fixError && <div className="readiness-error"><AlertTriangle size={16}/><span>{fixError}</span></div>}
          {fixResult && <div className="readiness-fix-success"><CheckCircle2 size={19}/><div><strong>Approved patch applied to a separate copy</strong><p>The original upload remains unchanged. Tests were not run, so the patch is not marked verified.</p></div><button type="button" className="readiness-code-download" onClick={downloadApprovedFix}><ArrowUpRight size={14}/> Download ZIP</button></div>}
        </section>}

        {fixModalOpen && fixProposal && isGitHubReadiness && (
          <GitHubFixCommitModal
            assessmentId={readinessAssessmentId}
            proposal={fixProposal}
            source={readinessSource}
            onClose={() => {
              setFixModalOpen(false);
              setFixProposal(null);
            }}
            onCommitted={() => {
              // The modal displays the committed branch and commit URL itself.
              // Do not route this result through the ZIP-download success state.
            }}
          />
        )}

        {fixModalOpen && fixProposal && !isGitHubReadiness && <div className="readiness-consent-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget && !fixApplying) setFixModalOpen(false); }}><section className="readiness-consent-modal" role="dialog" aria-modal="true" aria-labelledby="readiness-consent-title"><div className="readiness-consent-top"><span className="readiness-consent-icon"><ShieldCheck size={22}/></span><button className="readiness-consent-close" disabled={fixApplying} onClick={() => setFixModalOpen(false)} aria-label="Close consent dialog"><X size={17}/></button></div><div className="readiness-section-kicker">EXPLICIT APPROVAL REQUIRED</div><h2 id="readiness-consent-title">Review the proposed production change</h2><p className="readiness-consent-intro">ARENA will not change any project file until you accept these terms. Review the exact change and its limitations first.</p><div className="readiness-consent-summary"><strong>{fixProposal.title}</strong><span>{fixProposal.file}:{fixProposal.line}</span><p>{fixProposal.summary}</p></div><div className="readiness-diff-block"><div className="readiness-diff-heading"><span>PROPOSED DIFF</span><span>ONE LINE · ISOLATED COPY</span></div><div className="readiness-diff-line removed"><span>−</span><code>{fixProposal.original_line}</code></div><div className="readiness-diff-line added"><span>+</span><code>{fixProposal.proposed_line}</code></div></div><div className="readiness-consent-terms"><strong><LockKeyhole size={15}/> What you are authorizing</strong><ul><li>Apply only the displayed line change to a separate copy of this uploaded project.</li><li>Keep the original uploaded source and assessment evidence unchanged.</li><li>Create a downloadable ZIP of the changed copy; no repository push or deployment occurs.</li><li>Do not execute uploaded code, install dependencies, or run tests.</li><li>Label the change unverified until you validate it in your own environment.</li></ul><div className="readiness-consent-risk"><AlertTriangle size={16}/><span>{fixProposal.risk_note}</span></div></div><div className="readiness-consent-actions"><button className="readiness-consent-deny" disabled={fixApplying} onClick={() => { setFixModalOpen(false); setFixProposal(null); }}>Deny — keep source unchanged</button><button className="readiness-consent-accept" disabled={fixApplying} onClick={applyApprovedFix}>{fixApplying ? <><Loader2 size={16} className="spin"/> Creating isolated copy…</> : <><CheckCircle2 size={16}/> Accept & create fixed copy</>}</button></div><p className="readiness-consent-footnote">No acceptance is recorded until you press Accept. Closing or denying this dialog performs no code change.</p></section></div>}

        <footer className="readiness-footer"><span>ARENA / PRODUCTION READINESS CENTER</span><span>Evidence-led · Human-reviewed · No automatic code changes</span></footer>
      </main>
    </div>
  );
}

function AuthenticatedApp() {
  const [entered, setEntered] = useState(false);
  const [authChecking, setAuthChecking] = useState(true);

  useEffect(() => {
    let active = true;
    const token = sessionStorage.getItem("arena.auth.token");
    if (!token) {
      setAuthChecking(false);
      return () => { active = false; };
    }
    fetch(`${API_URL}/arena/auth/me`, { headers: { Authorization: `Bearer ${token}` } })
      .then((response) => {
        if (!response.ok) throw new Error("Session expired");
        return response.json();
      })
      .then((payload) => {
        if (!active) return;
        sessionStorage.setItem("arena.auth.user", JSON.stringify(payload.user));
        setEntered(true);
      })
      .catch(() => {
        sessionStorage.removeItem("arena.auth.token");
        sessionStorage.removeItem("arena.auth.user");
      })
      .finally(() => { if (active) setAuthChecking(false); });
    return () => { active = false; };
  }, []);

  const enterWorkspace = (authResult) => {
    if (!authResult?.token || !authResult?.user) return;
    sessionStorage.setItem("arena.auth.token", authResult.token);
    sessionStorage.setItem("arena.auth.user", JSON.stringify(authResult.user));
    setEntered(true);
  };

  if (authChecking) return <div className="arena-auth-loading" role="status">Restoring your ARENA session…</div>;
  if (!entered) return <ArenaWelcome onComplete={enterWorkspace} />;
  return <ArenaWorkspace />;
}

function App() {
  if (window.location.pathname.startsWith("/trust/")) return <PublicTrustCenter />;
  return <AuthenticatedApp />;
}

export default App;