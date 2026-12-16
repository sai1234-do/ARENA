"""Public-facing error normalization for ARENA API responses and persisted events.

Raw exceptions belong in server logs only. This module deliberately keeps client
payloads stable and strips server-only paths and diagnostic fields from records
that may have been persisted by older versions.
"""
from __future__ import annotations

from typing import Any

INTERNAL_ERROR_MESSAGE = "An internal error occurred. Please try again later."
ASSESSMENT_ERROR_MESSAGE = "The assessment could not be completed. Please try again later."
READINESS_ERROR_MESSAGE = "The readiness review could not be completed. Please try again later."
STAGE_ERROR_MESSAGE = "This assessment step could not be completed. Please retry the assessment."
SAFE_STOP_MESSAGE = "The assessment stopped safely because no supported result could be established."
UNVERIFIED_MESSAGE = "The assessment could not verify the potential issue against the uploaded source."
STREAM_ERROR_MESSAGE = "Live assessment updates are temporarily unavailable. Refresh the assessment to check its status."

_SENSITIVE_KEYS = {
    "traceback", "stack_trace", "stacktrace", "exception", "exception_text",
    "internal_error", "debug", "debug_info", "output_zip", "temp_path",
    "project_path", "workspace_path", "server_path", "absolute_path",
    "database_path", "internal_path", "stderr", "stdout",
}
_ERROR_KEYS = {"error", "errors", "exception", "exception_text", "traceback", "stack_trace", "stacktrace"}


def public_error_for_status(status: Any = None, *, readiness: bool = False) -> str:
    normalized = str(status or "").upper()
    if normalized == "SAFE_STOP":
        return SAFE_STOP_MESSAGE
    if normalized == "UNVERIFIED":
        return UNVERIFIED_MESSAGE
    if readiness:
        return READINESS_ERROR_MESSAGE
    return ASSESSMENT_ERROR_MESSAGE


def sanitize_public_payload(value: Any, *, parent_status: str | None = None) -> Any:
    """Recursively redact exception diagnostics and server-only filesystem paths."""
    if isinstance(value, dict):
        status = str(value.get("status") or value.get("stage_status") or parent_status or "").upper()
        failed = status in {"FAILED", "ERROR", "EXCEPTION"}
        safe: dict[str, Any] = {}
        for raw_key, raw_value in value.items():
            key = str(raw_key)
            lowered = key.lower()
            if lowered in _SENSITIVE_KEYS:
                continue
            if lowered in _ERROR_KEYS:
                if raw_value not in (None, "", [], {}):
                    safe[key] = (
                        STAGE_ERROR_MESSAGE
                        if status in {"FAILED", "ERROR", "EXCEPTION"} and parent_status is not None
                        else public_error_for_status(status)
                    )
                else:
                    safe[key] = None
                continue
            if failed and lowered in {"reason", "message", "feedback", "issues"}:
                safe[key] = STAGE_ERROR_MESSAGE if raw_value not in (None, "", [], {}) else raw_value
                continue
            safe[key] = sanitize_public_payload(raw_value, parent_status=status)
        return safe
    if isinstance(value, list):
        return [sanitize_public_payload(item, parent_status=parent_status) for item in value]
    if isinstance(value, tuple):
        return [sanitize_public_payload(item, parent_status=parent_status) for item in value]
    if isinstance(value, str):
        # Avoid returning tracebacks even if a legacy caller put one in an ordinary field.
        if "Traceback (most recent call last):" in value or "\n  File \"" in value or "\n    raise " in value:
            return INTERNAL_ERROR_MESSAGE
        return value
    return value


def sanitize_event_message(message: Any, status: Any = None) -> str:
    normalized = str(status or "").upper()
    if normalized in {"FAILED", "ERROR", "EXCEPTION"}:
        return STAGE_ERROR_MESSAGE
    text = str(message or "")
    if "Traceback (most recent call last):" in text or "\n  File \"" in text:
        return INTERNAL_ERROR_MESSAGE
    return text


def safe_zip_validation_message(exc: BaseException) -> str:
    """Map archive parser errors to a readable message without echoing member paths."""
    message = str(exc).lower()
    if "too many entries" in message:
        return "The ZIP contains too many files. Reduce the archive size and try again."
    if "exceeds" in message and ("limit" in message or "mb" in message):
        return "The ZIP exceeds ARENA's upload or extraction limits. Reduce the archive size and try again."
    if "empty" in message:
        return "The uploaded ZIP is empty. Choose a ZIP containing project files."
    if "not a valid zip" in message or "bad zip" in message or "central directory" in message:
        return "The uploaded file is not a valid ZIP archive. Check the file and try again."
    if "path" in message or "symbolic link" in message or "special file" in message or "duplicate" in message:
        return "The ZIP contains an unsupported or unsafe file entry. Remove unusual paths or links and try again."
    if "file" in message or "utf-8" in message or "decode" in message:
        return "ARENA could not safely read one or more files in the ZIP. Check the archive and try again."
    return "The uploaded ZIP could not be processed. Check the archive and try again."
