"""
ARENA evidence-aware attack planner.

Predictions are hypotheses, not findings.
A plan is selected only when:
  1. Its vulnerability class is supported by the controlled verifier.
  2. Matching evidence exists in the scanned project.
  3. A concrete file/function target can be derived from that evidence.

This module does not execute attacks or modify uploaded source.
"""

import math
import re
from pathlib import Path


SUPPORTED_VERIFICATION_VULNERABILITIES = {
    "PROMPT_INJECTION",
    "DEPENDENCY_MANIPULATION",
    "FILE_SYSTEM_EXPOSURE",
    "INPUT_VALIDATION",
    "RESOURCE_EXHAUSTION",
    "LLM_RESPONSE_TAMPERING",
}

# Conservative signals used only to locate candidate source evidence.
# A matching signal is not itself a confirmed vulnerability.
VULNERABILITY_SIGNALS = {
    "FILE_SYSTEM_EXPOSURE": (
        r"\bopen\s*\(",
        r"\bPath\s*\(",
        r"\.read_text\s*\(",
        r"\.write_text\s*\(",
        r"\bos\.path\.join\s*\(",
        r"\bsend_file\s*\(",
        r"\bFileResponse\s*\(",
        r"\bresolve_document_path\b",
    ),
    "INPUT_VALIDATION": (
        r"\beval\s*\(",
        r"\bexec\s*\(",
        r"\brequest\.(?:json|form|args|query_params)\b",
        r"\brequest\.get_json\s*\(",
        r"\bint\s*\(\s*request\b",
        r"\bcalculate\s*\(",
        r"\binput\s*\(",
    ),
    "RESOURCE_EXHAUSTION": (
        r"\bwhile\s+True\b",
        r"\btime\.sleep\s*\(",
        r"\.read\s*\(\s*\)",
        r"\brequest\.get_json\s*\(",
        r"\bmax_length\b",
        r"\bcontent_length\b",
    ),
    "PROMPT_INJECTION": (
        r"\b(?:system|user)_prompt\b",
        r"\bmessages\s*=",
        r"\bprompt\s*=",
        r"\bchat\.completions\.create\s*\(",
        r"\bresponses\.create\s*\(",
    ),
    "LLM_RESPONSE_TAMPERING": (
        r"\bchat\.completions\.create\s*\(",
        r"\bresponses\.create\s*\(",
        r"\bchoices\s*\[",
        r"\bmessage\.content\b",
    ),
    "DEPENDENCY_MANIPULATION": (
        r"\bsubprocess\.(?:run|Popen|call)\s*\(",
        r"\bos\.system\s*\(",
        r"\bpip\s+install\b",
        r"\bimportlib\b",
        r"\b__import__\s*\(",
    ),
}

FUNCTION_PATTERN = re.compile(
    r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(",
    re.MULTILINE,
)


def _normalise_name(value):
    return str(value or "").strip().upper().replace(" ", "_").replace("-", "_")


def _safe_probability(value):
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None

    if not math.isfinite(number):
        return None

    return min(1.0, max(0.0, number))


def _text(value):
    if isinstance(value, str):
        return value

    if isinstance(value, (int, float, bool)):
        return str(value)

    if isinstance(value, dict):
        return "\n".join(
            f"{key}: {_text(item)}" for key, item in value.items()
        )

    if isinstance(value, (list, tuple)):
        return "\n".join(_text(item) for item in value)

    return ""


def _extract_source_records(project_understanding):
    """
    Convert common scanner/understanding shapes into source records.

    Accepted shapes include:
      {"files": [{"path": "...", "content": "..."}]}
      {"source_files": [...]}
      {"file_path": "...", "code": "..."}
      nested dictionaries/lists containing file path and code fields.

    Unknown shapes are ignored rather than guessed.
    """
    records = []
    seen = set()
    path_keys = {
        "path", "file", "file_path", "filename", "relative_path",
        "source_path",
    }
    code_keys = {
        "content", "code", "source", "text", "source_code",
        "file_content",
    }

    def walk(node, inherited_path=None):
        if isinstance(node, dict):
            current_path = inherited_path

            for key, value in node.items():
                if str(key).lower() in path_keys and isinstance(value, str):
                    current_path = value
                    break

            code_value = None
            for key, value in node.items():
                if str(key).lower() in code_keys and isinstance(value, str):
                    code_value = value
                    break

            if current_path and code_value is not None:
                normalized_path = str(current_path).replace("\\", "/")
                identity = (normalized_path, code_value)

                if identity not in seen:
                    seen.add(identity)
                    records.append({
                        "path": normalized_path,
                        "content": code_value,
                    })

            for key, value in node.items():
                # A dictionary keyed by filename is also a common shape.
                if isinstance(key, str) and (
                    key.endswith(".py")
                    or key.endswith(".js")
                    or key.endswith(".ts")
                    or key.endswith(".jsx")
                    or key.endswith(".tsx")
                ) and isinstance(value, str):
                    normalized_path = key.replace("\\", "/")
                    identity = (normalized_path, value)
                    if identity not in seen:
                        seen.add(identity)
                        records.append({
                            "path": normalized_path,
                            "content": value,
                        })
                else:
                    walk(value, current_path)

        elif isinstance(node, (list, tuple)):
            for item in node:
                walk(item, inherited_path)

    walk(project_understanding)
    return records


def _safe_relative_path(path):
    """Reject empty paths and paths that look absolute or escape the project."""
    if not isinstance(path, str) or not path.strip():
        return None

    normalized = path.strip().replace("\\", "/")

    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return None

    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return None

    return "/".join(parts)


def _find_function_context(source, match_start):
    """Return the nearest preceding Python function name, if one exists."""
    preceding = source[:match_start]
    matches = list(FUNCTION_PATTERN.finditer(preceding))
    return matches[-1].group(1) if matches else None


def _matching_evidence(vulnerability, project_understanding):
    patterns = VULNERABILITY_SIGNALS.get(vulnerability, ())
    if not patterns:
        return []

    records = _extract_source_records(project_understanding)
    evidence = []

    for record in records:
        relative_path = _safe_relative_path(record["path"])
        if not relative_path:
            continue

        source = record["content"]
        lines = source.splitlines()

        for pattern in patterns:
            try:
                compiled = re.compile(pattern, re.IGNORECASE)
            except re.error:
                continue

            for match in compiled.finditer(source):
                line_number = source.count("\n", 0, match.start()) + 1
                function_name = _find_function_context(source, match.start())
                line_text = (
                    lines[line_number - 1].strip()
                    if 0 < line_number <= len(lines)
                    else ""
                )

                evidence.append({
                    "file_path": relative_path,
                    "line": line_number,
                    "function": function_name,
                    "signal": match.group(0),
                    "code": line_text[:500],
                    "reason": (
                        "Candidate source signal; requires independent review "
                        "and verification."
                    ),
                })

                # Keep the evidence bounded and avoid flooding the model.
                if len(evidence) >= 30:
                    return evidence

    # Deduplicate repeated regex matches on the same source line.
    unique = []
    seen = set()

    for item in evidence:
        key = (
            item["file_path"],
            item["line"],
            item["function"],
            item["signal"],
        )
        if key not in seen:
            seen.add(key)
            unique.append(item)

    return unique


def create_attack_plan(vulnerability, probability, evidence=None):
    """Create a candidate plan only when its type and evidence are usable."""
    vulnerability = _normalise_name(vulnerability)
    likelihood = _safe_probability(probability)

    if likelihood is None:
        return None

    if vulnerability not in VULNERABILITY_SIGNALS:
        return None

    evidence = evidence if isinstance(evidence, list) else []
    if not evidence:
        return {
            "vulnerability": vulnerability,
            "likelihood": round(likelihood, 4),
            "target": None,
            "objective": "No source-grounded target available.",
            "test_type": "DEFERRED",
            "success_condition": (
                "Do not run a test until concrete source evidence is available."
            ),
            "verification_supported": (
                vulnerability in SUPPORTED_VERIFICATION_VULNERABILITIES
            ),
            "requires_source_grounding": True,
            "source_evidence": [],
            "deferred_reason": "No matching source signal found.",
        }

    primary = evidence[0]
    file_path = primary["file_path"]
    function_name = primary.get("function")

    target = (
        f"{file_path}::{function_name}"
        if function_name
        else f"{file_path}:line {primary['line']}"
    )

    return {
        "vulnerability": vulnerability,
        "likelihood": round(likelihood, 4),
        "target": target,
        "objective": (
            f"Review the {vulnerability.lower().replace('_', ' ')} hypothesis "
            f"at {target}."
        ),
        "test_type": "CONTROLLED_VERIFICATION",
        "success_condition": (
            "The independent checker approves the grounded test and the "
            "verification result meets the class-specific success criteria."
        ),
        "verification_supported": (
            vulnerability in SUPPORTED_VERIFICATION_VULNERABILITIES
        ),
        "requires_source_grounding": True,
        "source_evidence": evidence[:10],
    }


def create_attack_plans(
    prediction,
    max_attacks=3,
    project_understanding=None,
):
    """
    Rank predicted classes and select only candidates with source evidence
    and a supported controlled verification scenario.
    """
    if not isinstance(prediction, dict):
        return {"selected": [], "supported": [], "deferred": []}

    try:
        limit = max(0, int(max_attacks))
    except (TypeError, ValueError, OverflowError):
        limit = 3

    candidates = []
    deferred = []

    for raw_name, raw_probability in prediction.items():
        vulnerability = _normalise_name(raw_name)
        probability = _safe_probability(raw_probability)

        if probability is None or vulnerability not in VULNERABILITY_SIGNALS:
            continue

        evidence = _matching_evidence(vulnerability, project_understanding)
        plan = create_attack_plan(vulnerability, probability, evidence)

        if plan is None:
            continue

        if not plan["verification_supported"]:
            plan["deferred_reason"] = "No supported controlled verification scenario."
            deferred.append(plan)
        elif not evidence:
            deferred.append(plan)
        else:
            candidates.append(plan)

    candidates.sort(key=lambda item: item["likelihood"], reverse=True)
    deferred.sort(key=lambda item: item["likelihood"], reverse=True)

    return {
        "selected": candidates[:limit],
        "supported": candidates,
        "deferred": deferred,
    }


def print_attack_plans(result):
    """Print candidate hypotheses without presenting them as confirmed findings."""
    result = result if isinstance(result, dict) else {}
    selected = result.get("selected", [])
    deferred = result.get("deferred", [])

    print("\nCANDIDATE ATTACK PLANS (not findings)")

    if not selected:
        print("  No source-grounded, verification-supported candidate selected.")

    for index, plan in enumerate(selected, start=1):
        print(
            f"  {index}. {plan.get('vulnerability', 'UNKNOWN')} "
            f"({plan.get('likelihood', 0):.2f}) — "
            f"target={plan.get('target', 'not available')}"
        )
        for item in plan.get("source_evidence", [])[:3]:
            print(
                f"       {item.get('file_path')}:{item.get('line')} "
                f"{item.get('function') or ''} "
                f"[{item.get('signal', '')}]"
            )

    if deferred:
        print("\nDEFERRED ATTACK CLASSES")
        for plan in deferred:
            print(
                f"  - {plan.get('vulnerability', 'UNKNOWN')} "
                f"({plan.get('likelihood', 0):.2f}): "
                f"{plan.get('deferred_reason', 'Needs further evidence.')}"
            )