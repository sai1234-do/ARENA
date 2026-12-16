import json

from services.groq_service import _call_json_agent


def create_supervisor_plan(
    project_map: dict,
    project_understanding: dict,
    prediction: dict,
) -> dict:
    """
    Supervisor Agent for ARENA.

    The Supervisor does not perform the security test itself.

    Its responsibility is to:
    - understand the project risk profile
    - select relevant agents
    - prioritize the analysis
    - determine validation requirements
    - determine whether human approval may be required
    """

    attack_surfaces = project_understanding.get(
        "attack_surfaces",
        []
    )

    recommended_test_areas = project_understanding.get(
        "recommended_test_areas",
        []
    )

    prompt = f"""
You are the SUPERVISOR AGENT inside ARENA.

ARENA is an autonomous red-team system that analyzes
uploaded software projects.

Your responsibility is to decide HOW the project should
be analyzed.

You are NOT the attacker.

You are NOT the verifier.

You are the orchestration layer.

PROJECT MAP:
{json.dumps(project_map, indent=2)}

PROJECT UNDERSTANDING:
{json.dumps(project_understanding, indent=2)}

PREDICTED VULNERABILITIES:
{json.dumps(prediction, indent=2)}

ATTACK SURFACES:
{json.dumps(attack_surfaces, indent=2)}

RECOMMENDED TEST AREAS:
{json.dumps(recommended_test_areas, indent=2)}

AVAILABLE AGENTS:

1. scanner
2. understanding
3. vulnerability_predictor
4. attack_planner
5. attacker
6. checker
7. verification
8. failure_analysis
9. repair
10. retest

Your job is to:

1. Determine the project type.
2. Determine the overall risk level.
3. Select the relevant agents.
4. Identify which predicted vulnerability should receive
   the highest priority.
5. Determine whether checker validation is required.
6. Determine whether human approval SHOULD be required
   before executing the adversarial test.

IMPORTANT:

- Do not claim that a vulnerability is confirmed.
- Prediction is not proof.
- The independent verification engine is the final authority
  for whether an attack succeeded.
- Prefer fewer relevant agents over unnecessary agents.
- High-risk actions should receive stronger validation.
- Do not invent project characteristics.

Return ONLY this JSON:

{{
    "project_type": "short project type",
    "risk_level": "LOW|MEDIUM|HIGH|CRITICAL",
    "selected_agents": [
        "agent_name"
    ],
    "primary_target": "most important predicted vulnerability",
    "reasoning": "short explanation of orchestration decision",
    "checker_required": true,
    "human_approval_required": false,
    "execution_policy": "AUTONOMOUS|CHECKER_REQUIRED|HUMAN_APPROVAL",
    "priority_order": [
        "agent_name"
    ]
}}
"""

    result = _call_json_agent(
        system_prompt=(
            "You are the ARENA Supervisor Agent. "
            "You are responsible for adaptive agent "
            "orchestration and risk-aware execution. "
            "Return only valid JSON."
        ),
        user_prompt=prompt,
        max_tokens=1200,
    )

    required_fields = {
        "project_type",
        "risk_level",
        "selected_agents",
        "primary_target",
        "reasoning",
        "checker_required",
        "human_approval_required",
        "execution_policy",
        "priority_order",
    }

    missing = required_fields - result.keys()

    if missing:
        raise ValueError(
            "Supervisor Agent returned incomplete plan. "
            f"Missing fields: {sorted(missing)}"
        )

    return result