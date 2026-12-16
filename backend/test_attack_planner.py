# test_attack_planner.py

from attack_planner import (
    create_attack_plans,
    print_attack_plans
)


prediction = {
    "PROMPT_INJECTION": 0.26,
    "CREDENTIAL_EXPOSURE": 0.22,
    "DEPENDENCY_MANIPULATION": 0.18,
    "INPUT_VALIDATION": 0.18,
    "RESOURCE_EXHAUSTION": 0.12,
    "LLM_RESPONSE_TAMPERING": 0.04,
    "FILE_SYSTEM_EXPOSURE": 0.0
}


print("===== ATTACK PLANNER TEST =====")

result = create_attack_plans(
    prediction,
    max_attacks=3
)

print_attack_plans(result)

print("\n===== SELECTED ATTACK =====")

selected = result["selected"]

if selected:
    attack = selected[0]

    print(f"Vulnerability: {attack['vulnerability']}")
    print(f"Likelihood: {attack['likelihood']}")
    print(f"Target: {attack['target']}")
    print(f"Test type: {attack['test_type']}")
    print(f"Verification supported: {attack['verification_supported']}")
else:
    print("No supported attack selected.")

print("\n===== DEFERRED ATTACKS =====")

deferred = result["deferred"]

if deferred:
    for attack in deferred:
        print(
            f"{attack['vulnerability']} "
            f"({attack['likelihood']:.2f}) "
            "-> DEFERRED"
        )
else:
    print("No deferred attacks.")

print("\n===== ATTACK PLANNING COMPLETE =====")