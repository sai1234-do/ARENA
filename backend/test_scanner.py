from project_scanner import scan_project


if __name__ == "__main__":

    project = r"C:\projects\ARENA HACK\backend"

    result = scan_project(project)

    print("\n===== ARENA PROJECT SCANNER =====")

    print(
        f"Project: {result['project_name']}"
    )

    print(
        f"Total supported files: "
        f"{result['total_files']}"
    )

    print("\nPython files:")

    for file in result["python_files"]:
        print(f"  - {file}")

    print("\nConfig files:")

    for file in result["config_files"]:
        print(f"  - {file}")

    print("\nDocumentation files:")

    for file in result["documentation_files"]:
        print(f"  - {file}")