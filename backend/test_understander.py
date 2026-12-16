from project_scanner import (
    scan_project,
    read_project_files
)

from services.groq_service import (
    understand_project
)


if __name__ == "__main__":

    project_path = r"C:\projects\ARENA HACK\backend"

    print("\n===== ARENA PROJECT SCAN =====")

    project_map = scan_project(
        project_path
    )

    project_files = read_project_files(
        project_path
    )

    print(
        f"Project: "
        f"{project_map['project_name']}"
    )

    print(
        f"Files analyzed: "
        f"{len(project_files)}"
    )

    print(
        "\n===== PROJECT UNDERSTANDER ====="
    )

    understanding = understand_project(
        project_map,
        project_files
    )

    print(
        "\nProject Summary:"
    )

    print(
        understanding.get(
            "project_summary",
            "N/A"
        )
    )

    print(
        "\nProject Type:"
    )

    print(
        understanding.get(
            "project_type",
            "N/A"
        )
    )

    print(
        "\nEntry Points:"
    )

    for item in understanding.get(
        "entry_points",
        []
    ):
        print(f"  - {item}")

    print(
        "\nComponents:"
    )

    for item in understanding.get(
        "components",
        []
    ):
        print(f"  - {item}")

    print(
        "\nAI/ML Components:"
    )

    for item in understanding.get(
        "ai_ml_components",
        []
    ):
        print(f"  - {item}")

    print(
        "\nAPI Endpoints:"
    )

    for item in understanding.get(
        "api_endpoints",
        []
    ):
        print(f"  - {item}")

    print(
        "\nInput Surfaces:"
    )

    for item in understanding.get(
        "input_surfaces",
        []
    ):
        print(f"  - {item}")

    print(
        "\nAttack Surfaces:"
    )

    for attack in understanding.get(
        "attack_surfaces",
        []
    ):
        print(
            f"  - {attack.get('surface')}"
        )
        print(
            f"    Risk: "
            f"{attack.get('risk_level')}"
        )
        print(
            f"    Reason: "
            f"{attack.get('reason')}"
        )

    print(
        "\nRecommended Attack Categories:"
    )

    for item in understanding.get(
        "recommended_attack_categories",
        []
    ):
        print(f"  - {item}")

    print(
        "\n===== UNDERSTANDING COMPLETE ====="
    )