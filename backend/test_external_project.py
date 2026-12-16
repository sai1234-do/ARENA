from pathlib import Path
import zipfile
import shutil

from project_ingestion import extract_project_zip
from arena_pipeline import run_arena


BASE_DIR = Path(__file__).resolve().parent

TEST_DIR = BASE_DIR / "external_test"

SOURCE_PROJECT = TEST_DIR / "sample_project"
ZIP_PATH = TEST_DIR / "sample_project.zip"


def create_sample_project():
    """
    Creates a tiny external project that ARENA can analyze.
    """

    if TEST_DIR.exists():
        shutil.rmtree(TEST_DIR)

    SOURCE_PROJECT.mkdir(
        parents=True,
        exist_ok=True
    )

    (SOURCE_PROJECT / "main.py").write_text(
        """
def predict(value):
    return value * 2


def process_user_input(value):
    return predict(value)


if __name__ == "__main__":
    print(process_user_input(5))
""".strip(),
        encoding="utf-8"
    )

    (SOURCE_PROJECT / "README.md").write_text(
        """
# Sample AI Project

A small external Python project submitted
to ARENA for autonomous security analysis.

The project accepts an input value and
passes it through a prediction function.
""".strip(),
        encoding="utf-8"
    )

    with zipfile.ZipFile(
        ZIP_PATH,
        "w",
        zipfile.ZIP_DEFLATED
    ) as archive:

        for file_path in SOURCE_PROJECT.rglob("*"):

            if file_path.is_file():

                archive.write(
                    file_path,
                    file_path.relative_to(
                        SOURCE_PROJECT
                    )
                )


def main():

    print(
        "\n============================================================"
    )
    print(
        "          ARENA EXTERNAL PROJECT TEST"
    )
    print(
        "============================================================"
    )

    # ---------------------------------------------------------
    # 1. CREATE EXTERNAL PROJECT
    # ---------------------------------------------------------

    print(
        "\n[1/3] Creating external project..."
    )

    create_sample_project()

    print(
        "External project created."
    )

    # ---------------------------------------------------------
    # 2. INGEST ZIP
    # ---------------------------------------------------------

    print(
        "\n[2/3] Ingesting project ZIP..."
    )

    ingestion = extract_project_zip(
        ZIP_PATH
    )

    project_path = ingestion[
        "project_path"
    ]

    print(
        f"Project ID: "
        f"{ingestion['project_id']}"
    )

    print(
        f"Project Path: "
        f"{project_path}"
    )

    print(
        f"Files Extracted: "
        f"{ingestion['file_count']}"
    )

    # ---------------------------------------------------------
    # 3. RUN ARENA
    # ---------------------------------------------------------

    print(
        "\n[3/3] Running ARENA against "
        "external project..."
    )

    result = run_arena(
        project_path
    )

    # ---------------------------------------------------------
    # FINAL RESULT
    # ---------------------------------------------------------

    print(
        "\n============================================================"
    )
    print(
        "             EXTERNAL PROJECT RESULT"
    )
    print(
        "============================================================"
    )

    print(
        f"ARENA STATUS: "
        f"{result.get('status', 'UNKNOWN')}"
    )

    print(
        f"PROJECT ANALYZED: "
        f"{result.get('project_path', 'UNKNOWN')}"
    )

    if result.get("error"):

        print(
            f"ERROR: "
            f"{result['error']}"
        )

    print(
        "============================================================"
    )


if __name__ == "__main__":
    main()