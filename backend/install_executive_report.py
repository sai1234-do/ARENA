from pathlib import Path
import re
import sys

main_path = Path(__file__).resolve().parent / "main.py"
if not main_path.exists():
    raise SystemExit("main.py was not found beside this installer.")

source = main_path.read_text(encoding="utf-8")
updated = source

# Add the router import once, adjacent to the existing product router imports.
if "from executive_report_routes import router as executive_report_router" not in updated:
    import_anchor = "from dependency_intelligence_routes import router as dependency_intelligence_router"
    if import_anchor not in updated:
        raise SystemExit(
            "Could not locate the Dependency Intelligence router import in main.py. "
            "No changes were made; add the Executive Report router import beside the other router imports."
        )
    updated = updated.replace(
        import_anchor,
        import_anchor + "\nfrom executive_report_routes import router as executive_report_router",
        1,
    )

# Mount it after the existing product routers.
if "app.include_router(executive_report_router)" not in updated:
    include_anchor = "app.include_router(dependency_intelligence_router)"
    if include_anchor not in updated:
        raise SystemExit(
            "Could not locate the Dependency Intelligence include_router call in main.py. "
            "No changes were made; mount executive_report_router beside the other product routers."
        )
    updated = updated.replace(
        include_anchor,
        include_anchor + "\napp.include_router(executive_report_router)",
        1,
    )

if updated != source:
    backup = main_path.with_suffix(".py.executive-report-backup")
    if not backup.exists():
        backup.write_text(source, encoding="utf-8")
    main_path.write_text(updated, encoding="utf-8")
    print("Executive Security Report router mounted. Backup:", backup.name)
else:
    print("Executive Security Report router is already mounted.")
