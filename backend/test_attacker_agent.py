
from project_scanner import scan_project, read_project_files
from services.groq_service import understand_project
from vulnerability_predictor import predict_vulnerabilities
from attack_planner import create_attack_plans, print_attack_plans
from attacker_agent import generate_attack, print_attack_specification


if __name__ == "__main__":
    project_path = r"C:\projects\ARENA HACK\backend"

    print("\n===== PROJECT SCAN =====")

    project_map = scan_project(project_path)
    project_files = read_project_files(project_path)

    print(f"Files analyzed: {len(project_files)}")

    print("\n===== PROJECT UNDERSTANDING =====")

    understanding = understand_project(
        project_map,
        project_files
    )

    print(
        understanding.get(
            "project_summary",
            "N/A"
        )
    )

    print("\n===== ML VULNERABILITY PREDICTOR =====")

    prediction = predict_vulnerabilities(
        understanding,
        project_files
    )

    for item in prediction["predictions"]:
        print(
            f"{item['vulnerability']}: "
            f"{item['probability']}"
        )

    
    print("\n===== ATTACK PLANNER =====")

    prediction_items = prediction.get("predictions", [])

    prediction_scores = {
        item["vulnerability"]: item["probability"]
        for item in prediction_items
        if isinstance(item, dict)
        and "vulnerability" in item
        and "probability" in item
    }

    plans = create_attack_plans(
        prediction_scores,
        max_attacks=1
    )
    
    print_attack_plans(plans)

    attack_plan = (plans.get("selected") or [None])[0]

    if attack_plan is None:
        print(
            "\nNo supported attack plan was selected. "
            "Stopping the standalone diagnostic safely."
        )
        raise SystemExit(0)

    print(
        f"Selected vulnerability: "
        f"{attack_plan['vulnerability']}"
    )

    print("\n===== ATTACKER AGENT =====")

    attack = generate_attack(
        understanding,
        attack_plan
    )

    print_attack_specification(
        attack
    )

    print("\n===== ATTACK GENERATION COMPLETE =====")