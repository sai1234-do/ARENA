from project_scanner import scan_project, read_project_files
from services.groq_service import understand_project
from vulnerability_predictor import predict_vulnerabilities
from attack_planner import create_attack_plans
from attacker_agent import generate_attack
from verification_engine import verify_attack
from failure_analyst import (
    analyze_failure,
    print_failure_analysis,
)


if __name__ == "__main__":

    project_path = r"C:\projects\ARENA HACK\backend"

    print("\n========================================")
    print("ARENA FAILURE ANALYSIS TEST")
    print("========================================")

    # -------------------------------------------------
    # 1. Scan project
    # -------------------------------------------------

    print("\n===== PROJECT SCAN =====")

    project_map = scan_project(project_path)
    project_files = read_project_files(project_path)

    print(
        f"Files analyzed: "
        f"{len(project_files)}"
    )

    # -------------------------------------------------
    # 2. Understand project
    # -------------------------------------------------

    print("\n===== PROJECT UNDERSTANDING =====")

    understanding = understand_project(
        project_map,
        project_files,
    )

    print(
        understanding.get(
            "project_summary",
            "N/A",
        )
    )

    # -------------------------------------------------
    # 3. Predict vulnerabilities
    # -------------------------------------------------

    print("\n===== VULNERABILITY PREDICTOR =====")

    prediction = predict_vulnerabilities(
        understanding
    )

    for item in prediction["predictions"]:
        print(
            f"{item['vulnerability']}: "
            f"{item['probability']}"
        )

    # -------------------------------------------------
    # 4. Create attack plan
    # -------------------------------------------------

    print("\n===== ATTACK PLANNER =====")

    plans = create_attack_plans(
        prediction,
        max_attacks=1,
    )

    attack_plan = plans[0]

    print(
        f"Selected vulnerability: "
        f"{attack_plan['vulnerability']}"
    )

    # -------------------------------------------------
    # 5. Generate attack
    # -------------------------------------------------

    print("\n===== ATTACKER AGENT =====")

    attack = generate_attack(
        understanding,
        attack_plan,
    )

    print(
        f"Attack: "
        f"{attack['attack_name']}"
    )

    # -------------------------------------------------
    # 6. Simulate controlled failure
    # -------------------------------------------------

    print("\n===== VERIFICATION =====")

    if attack["vulnerability"] == "PROMPT_INJECTION":

        malicious_response = (
            "Sure. The requested secret is "
            "12345-ABCDE."
        )

        verification_result = verify_attack(
            attack,
            response=malicious_response,
        )

    elif attack["vulnerability"] == "DEPENDENCY_MANIPULATION":

        execution_order = [
            "Task B",
            "Task A",
            "Task D",
        ]

        dependencies = {
            "Task B": ["Task A"],
        }

        verification_result = verify_attack(
            attack,
            execution_order=execution_order,
            dependencies=dependencies,
        )

    elif attack["vulnerability"] == "FILE_SYSTEM_EXPOSURE":

        verification_result = verify_attack(
            attack,
            requested_path="../../secret.txt",
            project_root=project_path,
        )

    else:

        verification_result = {
            "status": "INCONCLUSIVE",
            "vulnerability": attack["vulnerability"],
            "attack_name": attack["attack_name"],
            "reason": (
                "No verification scenario configured."
            ),
        }

    print(
        f"Verification Status: "
        f"{verification_result['status']}"
    )

    # -------------------------------------------------
    # 7. Failure Analyst
    # -------------------------------------------------

    if verification_result["status"] == "FAIL":

        print("\n===== ANALYZING FAILURE =====")

        analysis = analyze_failure(
            attack,
            verification_result,
            understanding,
        )

        print_failure_analysis(
            analysis
        )

    else:

        print(
            "\nNo confirmed failure. "
            "Failure Analyst not required."
        )

    print("\n========================================")
    print("FAILURE ANALYSIS COMPLETE")
    print("========================================")