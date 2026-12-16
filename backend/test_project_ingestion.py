from pathlib import Path
import zipfile

from project_ingestion import (
    extract_project_zip
)


BASE_DIR = Path(__file__).resolve().parent

TEST_DIR = (
    BASE_DIR
    / "test_upload"
)

TEST_DIR.mkdir(
    exist_ok=True
)

SOURCE_PROJECT = (
    TEST_DIR
    / "sample_project"
)

SOURCE_PROJECT.mkdir(
    exist_ok=True
)

(
    SOURCE_PROJECT
    / "main.py"
).write_text(
    """
def predict(value):
    return value * 2


if __name__ == "__main__":
    print(predict(5))
""".strip(),
    encoding="utf-8"
)

(
    SOURCE_PROJECT
    / "README.md"
).write_text(
    """
# Sample AI Project

A tiny project used to test ARENA
external project ingestion.
""".strip(),
    encoding="utf-8"
)

ZIP_PATH = (
    TEST_DIR
    / "sample_project.zip"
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


print("\n===== ARENA PROJECT INGESTION TEST =====")

result = extract_project_zip(
    ZIP_PATH
)

print(
    "Project ID:",
    result["project_id"]
)

print(
    "Extracted Path:",
    result["project_path"]
)

print(
    "Files Extracted:",
    result["file_count"]
)

print("\nExtracted Files:")

for file_path in Path(
    result["project_path"]
).rglob("*"):

    if file_path.is_file():
        print(
            " -",
            file_path.relative_to(
                result["project_path"]
            )
        )

print(
    "\n🔥 PROJECT INGESTION SUCCESSFUL"
)