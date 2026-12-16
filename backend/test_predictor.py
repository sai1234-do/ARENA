from project_scanner import (
    scan_project,
    read_project_files
)

from services.groq_service import (
    understand_project
)

from vulnerability_predictor import (
    predict_vulnerabilities
)


if __name__ == "__main__":

    project_path = r"C:\projects\ARENA HACK\backend"

    print(
        "\n===== PROJECT SCAN ====="
    )

    project_map = scan_project(
        project_path
    )

    project_files = read_project_files(
        project_path
    )

    print(
        f"Files analyzed: "
        f"{len(project_files)}"
    )

    print(
        "\n===== PROJECT UNDERSTANDING ====="
    )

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

    print(
        "\n===== ML VULNERABILITY PREDICTOR ====="
    )

    prediction = predict_vulnerabilities(
        understanding
    )

    print(
        "\nExtracted Features:"
    )

    for feature, value in prediction[
        "features"
    ].items():

        print(
            f"  {feature}: {value}"
        )

    print(
        "\nRisk Predictions:"
    )

    for item in prediction[
        "predictions"
    ]:

        print(
            f"  {item['vulnerability']}: "
            f"{item['probability']}"
        )

    print(
        "\nTop Vulnerabilities:"
    )

    for item in prediction[
        "top_vulnerabilities"
    ]:

        print(
            f"  ⚠️ {item}"
        )

    print(
        "\n===== PREDICTION COMPLETE ====="
    )