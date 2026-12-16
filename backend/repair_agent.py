"""Proposal-only defensive repair guidance for ARENA.

This module never edits project files. Model output is treated as untrusted and
must be parsed and schema-checked before it is returned to the pipeline.
"""

import json
import re
from typing import Any

from services.groq_service import client


_REQUIRED_FIELDS = {
    "repair_name",
    "affected_component",
    "repair_strategy",
    "files_to_review",
    "changes",
    "expected_behavior",
    "validation_criteria",
    "risk_level",
}
_ALLOWED_RISK_LEVELS = {"LOW", "MEDIUM", "HIGH"}


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _json_candidate(content: str) -> str:
    """Remove common markdown wrappers and isolate a JSON object if possible."""
    text = (content or "").strip().lstrip("\ufeff")
    if not text:
        raise ValueError("Repair Agent returned empty output.")

    fenced = re.search(r"```(?:json)?\s*(.*?)```", text, re.I | re.S)
    if fenced:
        text = fenced.group(1).strip()

    # Responses sometimes include a short preamble. Find the first object start.
    start = text.find("{")
    if start > 0:
        text = text[start:]

    # Do not silently truncate an incomplete object; json.loads will reject it.
    return text.strip()


def _parse_repair_json(content: str) -> dict:
    candidate = _json_candidate(content)
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Repair Agent returned malformed or truncated JSON "
            f"(line {exc.lineno}, column {exc.colno}): {exc.msg}"
        ) from exc

    if not isinstance(parsed, dict):
        raise ValueError("Repair Agent response must be a JSON object.")
    return parsed


def _normalise_repair(repair: dict) -> dict:
    missing = _REQUIRED_FIELDS - repair.keys()
    if missing:
        raise ValueError(
            "Repair Agent returned incomplete proposal. "
            f"Missing fields: {sorted(missing)}"
        )

    for key in (
        "repair_name",
        "affected_component",
        "repair_strategy",
        "expected_behavior",
    ):
        if not isinstance(repair.get(key), str) or not repair[key].strip():
            raise ValueError(f"Repair Agent field {key!r} must be a non-empty string.")

    for key in ("files_to_review", "changes", "validation_criteria"):
        if not isinstance(repair.get(key), list):
            repair[key] = []
        # Keep only safe, displayable values; do not accept arbitrary objects.
        repair[key] = [
            item for item in repair[key]
            if isinstance(item, (str, dict))
        ]

    risk = str(repair.get("risk_level", "MEDIUM")).upper()
    repair["risk_level"] = risk if risk in _ALLOWED_RISK_LEVELS else "MEDIUM"
    repair["source_modified"] = False
    repair["repair_status"] = "PROPOSAL_ONLY"
    return repair


def _fallback_repair(
    project_understanding: dict,
    attack: dict,
    reason: str,
) -> dict:
    """Return conservative advisory guidance if model output cannot be parsed."""
    attack = _as_dict(attack)
    project_understanding = _as_dict(project_understanding)
    vulnerability = str(
        attack.get("vulnerability")
        or attack.get("attack_type")
        or "unconfirmed weakness"
    )
    target = str(
        attack.get("target")
        or attack.get("target_file")
        or "the evidence-backed component identified by the assessment"
    )
    summary = project_understanding.get("project_summary")
    if not isinstance(summary, str):
        summary = ""

    files = []
    for evidence in project_understanding.get("source_evidence", []) if isinstance(
        project_understanding.get("source_evidence", []), list
    ) else []:
        if isinstance(evidence, dict):
            path = evidence.get("file") or evidence.get("path") or evidence.get("filename")
            if isinstance(path, str) and path.strip() and path not in files:
                files.append(path.strip())
        if len(files) >= 5:
            break

    # This is guidance only; it intentionally makes no claim that a weakness
    # has been confirmed or that any code has been changed.
    return {
        "repair_name": f"Review {vulnerability} handling",
        "affected_component": target,
        "repair_strategy": (
            "Advisory fallback only: review the cited component and its source evidence; "
            "define the intended security invariant; add a minimal regression test for "
            "the relevant boundary; and implement the smallest defensive change only "
            "after the weakness is independently confirmed. "
            "Automated repair generation was unavailable because model output was invalid."
        ),
        "files_to_review": files,
        "changes": [
            {
                "file": path,
                "change": (
                    "Review this file for the evidence-backed behavior; no source change "
                    "has been applied by ARENA."
                ),
            }
            for path in files
        ],
        "expected_behavior": (
            "The component enforces its documented security boundary and rejects invalid "
            "or unauthorized behavior; the exact expected result must be specified by a "
            "deterministic test before implementation."
        ),
        "validation_criteria": [
            "Create a deterministic regression test for the specific source behavior.",
            "Run the relevant tests and confirm expected valid behavior remains intact.",
            "Do not mark the issue fixed until a retest passes against the modified source.",
        ],
        "risk_level": "MEDIUM",
        "source_modified": False,
        "repair_status": "PROPOSAL_ONLY_FALLBACK",
        "generation_warning": reason,
    }


def generate_repair(
    project_understanding: dict,
    attack: dict,
    verification_result: dict,
    failure_analysis: dict,
) -> dict:
    """Generate a structured defensive repair proposal without modifying files."""
    project_understanding = _as_dict(project_understanding)
    attack = _as_dict(attack)
    verification_result = _as_dict(verification_result)
    failure_analysis = _as_dict(failure_analysis)

    # Do not imply a confirmed weakness when verification did not confirm one.
    confirmed = bool(
        verification_result.get("confirmed")
        or verification_result.get("verified")
        or verification_result.get("vulnerability_confirmed")
    )
    project_summary = project_understanding.get(
        "project_summary", "No project summary available."
    )
    if not isinstance(project_summary, str):
        project_summary = str(project_summary)

    prompt = f"""
You are the Repair Agent in ARENA, an autonomous security assessment system.

Your output is a defensive repair PROPOSAL only.
Do not execute code, modify files, generate shell commands, or claim a repair was applied.
Do not claim a weakness is confirmed unless the verification result explicitly says so.
Do not invent source files. Use only files supported by the project evidence.
If verification is inconclusive, frame all advice as conditional.

PROJECT UNDERSTANDING:
{project_summary[:12000]}

ATTACK:
{json.dumps(attack, ensure_ascii=False, default=str)[:8000]}

VERIFICATION RESULT:
{json.dumps(verification_result, ensure_ascii=False, default=str)[:6000]}

FAILURE ANALYSIS:
{json.dumps(failure_analysis, ensure_ascii=False, default=str)[:6000]}

Return ONLY one valid JSON object with exactly these fields:
{{
  "repair_name": "short descriptive repair name",
  "affected_component": "component supported by the evidence",
  "repair_strategy": "defensive strategy; do not claim changes were applied",
  "files_to_review": ["existing evidence-backed file path"],
  "changes": [
    {{"file": "existing evidence-backed file path", "change": "specific proposed defensive change"}}
  ],
  "expected_behavior": "expected behavior after a future implemented repair",
  "validation_criteria": ["deterministic test criterion"],
  "risk_level": "LOW|MEDIUM|HIGH"
}}
""".strip()

    try:
        response = client.chat.completions.create(
            model="openai/gpt-oss-120b",
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a defensive software repair engineer. "
                        "Return a single valid JSON object and no markdown."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
            temperature=0.1,
            max_tokens=1400,
        )
        content = response.choices[0].message.content or ""
        repair = _parse_repair_json(content)
        repair = _normalise_repair(repair)
        repair["source_modified"] = False
        repair["repair_status"] = "PROPOSAL_ONLY"
        if not confirmed:
            repair["verification_note"] = (
                "The supplied verification result did not explicitly confirm a weakness; "
                "this output is advisory and must not be presented as a confirmed finding."
            )
        return repair
    except Exception as exc:
        reason = f"{type(exc).__name__}: {exc}"
        print(f"Advisory repair guidance generation failed; using safe fallback: {reason}")
        return _fallback_repair(project_understanding, attack, reason)


def print_repair_proposal(repair: dict) -> None:
    repair = _as_dict(repair)
    print("\n===== REPAIR AGENT =====")
    print(f"Repair: {repair.get('repair_name', 'Advisory repair review')}")
    print(f"Affected Component: {repair.get('affected_component', 'Not specified')}")
    print(f"Risk Level: {repair.get('risk_level', 'MEDIUM')}")
    print(f"Status: {repair.get('repair_status', 'PROPOSAL_ONLY')}")
    print("\nRepair Strategy:")
    print(repair.get("repair_strategy", "No strategy supplied."))

    print("\nFiles To Review:")
    for file_name in repair.get("files_to_review", []):
        print(f"  - {file_name}")

    print("\nProposed Changes:")
    for change in repair.get("changes", []):
        print(f"  - {change}")

    print("\nExpected Behavior:")
    print(repair.get("expected_behavior", "Not specified"))

    print("\nValidation Criteria:")
    for criterion in repair.get("validation_criteria", []):
        print(f"  - {criterion}")
