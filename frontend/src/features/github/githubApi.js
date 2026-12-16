
import { API_BASE_URL } from "../../config/api.js";

const API_URL = API_BASE_URL;

const DEFAULT_TIMEOUT_MS = 30_000;



/* -------------------------------------------------------
   URL HELPERS
------------------------------------------------------- */

export function githubApiUrl(path) {
  if (typeof path !== "string" || !path.trim()) {
    throw new GitHubApiError("Invalid API request path.", {
      code: "INVALID_PATH",
    });
  }

  if (/^https?:\/\//i.test(path)) {
    throw new GitHubApiError(
      "External URLs are not allowed through the ARENA API helper.",
      { code: "INVALID_PATH" },
    );
  }

  return `${API_URL}${path.startsWith("/") ? path : `/${path}`}`;
}

/* -------------------------------------------------------
   CUSTOM ERROR
------------------------------------------------------- */

export class GitHubApiError extends Error {
  constructor(
    message,
    {
      status = 0,
      code = "API_ERROR",
      details = null,
    } = {},
  ) {
    super(message);
    this.name = "GitHubApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

/* -------------------------------------------------------
   AUTHENTICATION
------------------------------------------------------- */

function getArenaToken() {
  try {
    return (
      sessionStorage.getItem("arena.auth.token") || ""
    ).trim();
  } catch {
    return "";
  }
}

function buildHeaders(options = {}) {
  const headers = new Headers(options.headers || {});

  // Preserve explicitly supplied authorization.
  // Otherwise attach the active ARENA workspace token.
  if (!headers.has("Authorization")) {
    const token = getArenaToken();

    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
  }

  // Do not manually set multipart/form-data.
  // The browser must generate its boundary for FormData.
  const body = options.body;

  const isFormData =
    typeof FormData !== "undefined" &&
    body instanceof FormData;

  const isBlob =
    typeof Blob !== "undefined" &&
    body instanceof Blob;

  const isSearchParams =
    typeof URLSearchParams !== "undefined" &&
    body instanceof URLSearchParams;

  if (
    body != null &&
    !isFormData &&
    !isBlob &&
    !isSearchParams &&
    !headers.has("Content-Type")
  ) {
    if (typeof body === "string") {
      headers.set("Content-Type", "application/json");
    }
  }

  if (!headers.has("Accept")) {
    headers.set("Accept", "application/json");
  }

  return headers;
}

/* -------------------------------------------------------
   SAFE ERROR MESSAGES
------------------------------------------------------- */

function getErrorMessage(status, payload) {
  const serverDetail =
    typeof payload?.detail === "string"
      ? payload.detail.trim()
      : "";

  // Allow useful, short, user-facing API validation messages.
  const safeDetail =
    serverDetail &&
    serverDetail.length <= 240 &&
    !/traceback|exception|stack trace|internal server|sqlalchemy|sqlite|password|token|secret/i.test(
      serverDetail,
    )
      ? serverDetail
      : "";

  if (status === 400) {
    return safeDetail ||
      "The submitted GitHub information is invalid. Review your selection.";
  }

  if (status === 401) {
    return (
      "Your ARENA login session may have expired, or your GitHub connection is no longer valid. Sign in again and check GitHub authorization."
    );
  }

  if (status === 403) {
    return (
      safeDetail ||
      "Access denied. Check your workspace permissions and GitHub repository access."
    );
  }

  if (status === 404) {
    return (
      safeDetail ||
      "The requested GitHub resource or saved assessment could not be found."
    );
  }

  if (status === 408) {
    return "The request timed out. Check the assessment status before retrying.";
  }

  if (status === 409) {
    return (
      safeDetail ||
      "The repository or assessment state has changed. Refresh and try again."
    );
  }

  if (status === 413) {
    return "The repository archive is too large for ARENA to process.";
  }

  if (status === 415) {
    return "The server rejected the request format. Refresh ARENA and try again.";
  }

  if (status === 422) {
    return (
      safeDetail ||
      "The submitted information failed validation. Refresh your selection and try again."
    );
  }

  if (status === 429) {
    return "Too many requests. Wait briefly before trying again.";
  }

  if (status >= 500) {
    return "An internal or upstream service error occurred. Please try again later.";
  }

  return `The GitHub request could not be completed (HTTP ${status}).`;
}

/* -------------------------------------------------------
   RESPONSE PARSING
------------------------------------------------------- */

async function parseResponse(response) {
  if (response.status === 204 || response.status === 205) {
    return {};
  }

  const text = await response.text().catch(() => "");

  if (!text.trim()) {
    return {};
  }

  try {
    return JSON.parse(text);
  } catch {
    if (response.ok) {
      return { text };
    }

    return {};
  }
}

/* -------------------------------------------------------
   MAIN API REQUEST
------------------------------------------------------- */

export async function githubApi(path, options = {}) {
  const {
    timeoutMs = DEFAULT_TIMEOUT_MS,
    signal: externalSignal,
    ...fetchOptions
  } = options;

  if (
    !Number.isFinite(timeoutMs) ||
    timeoutMs <= 0
  ) {
    throw new GitHubApiError("Invalid request timeout.", {
      code: "INVALID_TIMEOUT",
    });
  }

  if (typeof fetch !== "function") {
    throw new GitHubApiError(
      "Your browser does not support the required network functionality.",
      { code: "FETCH_UNAVAILABLE" },
    );
  }

  const controller = new AbortController();

  let timedOut = false;
  let externallyAborted = false;

  const timeoutId = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  const abortFromExternalSignal = () => {
    externallyAborted = true;
    controller.abort();
  };

  if (externalSignal?.aborted) {
    externallyAborted = true;
    controller.abort();
  } else {
    externalSignal?.addEventListener(
      "abort",
      abortFromExternalSignal,
      { once: true },
    );
  }

  let response;

  try {
    response = await fetch(githubApiUrl(path), {
      ...fetchOptions,

      // Keep GitHub's HttpOnly session cookie.
      credentials: "include",

      // Attach ARENA workspace authentication.
      headers: buildHeaders(fetchOptions),

      // Support request timeout and external cancellation.
      signal: controller.signal,
    });
  } catch (error) {
    if (timedOut) {
      throw new GitHubApiError(
        "The request timed out. Check the connection and assessment status before retrying.",
        { code: "TIMEOUT" },
      );
    }

    if (externallyAborted || externalSignal?.aborted) {
      throw new GitHubApiError(
        "The request was cancelled.",
        { code: "CANCELLED" },
      );
    }

    throw new GitHubApiError(
      "ARENA API is unreachable. Check that the backend is running and try again.",
      {
        code: "NETWORK_ERROR",
        details: null,
      },
    );
  } finally {
    clearTimeout(timeoutId);

    externalSignal?.removeEventListener(
      "abort",
      abortFromExternalSignal,
    );
  }

  let payload;

  try {
    payload = await parseResponse(response);
  } catch {
    throw new GitHubApiError(
      "ARENA returned an unreadable response. Please refresh and try again.",
      {
        status: response.status,
        code: "INVALID_RESPONSE",
      },
    );
  }

  if (!response.ok) {
    throw new GitHubApiError(
      getErrorMessage(response.status, payload),
      {
        status: response.status,
        code:
          response.status === 401
            ? "SESSION_EXPIRED"
            : response.status === 404
              ? "RESOURCE_NOT_FOUND"
              : "HTTP_ERROR",
        details: null,
      },
    );
  }

  return payload;
}

/* -------------------------------------------------------
   GITHUB OAUTH
------------------------------------------------------- */

export function beginGitHubAuthorization() {
  if (typeof window === "undefined") {
    throw new GitHubApiError(
      "GitHub authorization can only start in a browser.",
      { code: "BROWSER_REQUIRED" },
    );
  }

  window.location.assign(
    githubApiUrl("/arena/github/connect"),
  );
}
