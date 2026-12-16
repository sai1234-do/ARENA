import json
from services.groq_service import client


def analyze_failure(
    attack: dict,
    verification_result: dict,
    project_understanding: dict,
) -> dict:
    """
    Analyze a verified attack failure.

    The verifier determines whether the attack succeeded.
    The Failure Analyst explains why it succeeded.
    """

    project_summary = project_understanding.get(
        "project_summary",
        "No project summary available."
    )

    prompt = f"""
You are the Failure Analyst in ARENA,
an autonomous AI red-team and robustness engineering system.

A deterministic verification engine has already confirmed
that an adversarial test exposed a weakness.

Your job is to diagnose the failure.

IMPORTANT:
- Do NOT question the verification result.
- Do NOT claim that an attack succeeded unless the verifier says FAIL.
- Identify the likely root cause.
- Identify the affected component.
- Explain the security/robustness impact.
- Recommend a concrete repair direction.
- Do not generate executable exploit code.
- Return ONLY valid JSON.

PROJECT:
{project_summary}

ATTACK:
{json.dumps(attack, indent=2)}

VERIFICATION RESULT:
{json.dumps(verification_result, indent=2)}

Return exactly this JSON structure:

{{
    "failure_confirmed": true,
    "root_cause": "specific technical root cause",
    "affected_component": "component responsible for the weakness",
    "evidence": "evidence from the verification result",
    "impact": "what can happen because of this weakness",
    "repair_direction": "specific defensive change that should be made",
    "priority": "LOW|MEDIUM|HIGH|CRITICAL"
}}
"""

    response = client.chat.completions.create(
        model="openai/gpt-oss-120b",
        messages=[
            {
                "role": "system",
                "content": (
                    "You are a software security failure analyst. "
                    "Return only valid JSON."
                ),
            },
            {
                "role": "user",
                "content": prompt,
            },
        ],
        temperature=0.2,
        max_tokens=700,
    )

    content = response.choices[0].message.content.strip()

    try:
        analysis = json.loads(content)

    except json.JSONDecodeError:

        if "```json" in content:
            content = content.split("```json", 1)[1]
            content = content.split("```", 1)[0].strip()

        elif "```" in content:
            content = content.split("```", 1)[1]
            content = content.split("```", 1)[0].strip()

        analysis = json.loads(content)

    required_fields = {
        "failure_confirmed",
        "root_cause",
        "affected_component",
        "evidence",
        "impact",
        "repair_direction",
        "priority",
    }

    missing_fields = required_fields - analysis.keys()

    if missing_fields:
        raise ValueError(
            "Failure Analyst returned incomplete analysis. "
            f"Missing fields: {sorted(missing_fields)}"
        )

    allowed_priorities = {
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    }

    if analysis["priority"] not in allowed_priorities:
        analysis["priority"] = "MEDIUM"

    return analysis


def print_failure_analysis(analysis: dict) -> None:
    print("\n===== FAILURE ANALYST =====")

    print(
        f"Failure Confirmed: "
        f"{analysis['failure_confirmed']}"
    )

    print(
        f"Root Cause: "
        f"{analysis['root_cause']}"
    )

    print(
        f"Affected Component: "
        f"{analysis['affected_component']}"
    )

    print(
        f"Evidence: "
        f"{analysis['evidence']}"
    )

    print(
        f"Impact: "
        f"{analysis['impact']}"
    )

    print(
        f"Repair Direction: "
        f"{analysis['repair_direction']}"
    )

    print(
        f"Priority: "
        f"{analysis['priority']}"
    )