"""Migrate Dependency Intelligence data from SQLite to MongoDB."""
from __future__ import annotations

import argparse
import sqlite3
from pathlib import Path

from dependency_store import migrate_legacy_rows


DB_PATH = (
    Path(__file__).resolve().parent
    / "workspace"
    / "dependency_intelligence.sqlite3"
)


def _table_exists(con: sqlite3.Connection, table: str) -> bool:
    row = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    ).fetchone()
    return row is not None


def _read_table(con: sqlite3.Connection, table: str) -> list[dict]:
    if not _table_exists(con, table):
        return []

    columns = [
        item[1]
        for item in con.execute(f'PRAGMA table_info("{table}")').fetchall()
    ]

    rows = con.execute(f'SELECT * FROM "{table}"').fetchall()

    return [
        dict(zip(columns, row))
        for row in rows
    ]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Migrate Dependency Intelligence SQLite data to MongoDB."
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write migrated records to MongoDB.",
    )
    args = parser.parse_args()

    if not DB_PATH.exists():
        print(f"SQLite database not found: {DB_PATH}")
        return 1

    con = sqlite3.connect(DB_PATH)

    try:
        reports = _read_table(con, "dependency_analyses")
        evidence = _read_table(con, "openvex_evidence_links")
    finally:
        con.close()

    print(f"SQLite source: {DB_PATH}")
    print(f"Dependency reports found: {len(reports)}")
    print(f"OpenVEX evidence links found: {len(evidence)}")

    if reports:
        print(
            "Report IDs found: "
            + ", ".join(
                str(row.get("analysis_id"))
                for row in reports
            )
        )

    if not args.apply:
        print("DRY RUN: no MongoDB writes performed.")
        print("Run with --apply to migrate these records.")
        return 0

    result = migrate_legacy_rows(reports, evidence)

    print("Migration completed.")
    print(
        f"Dependency reports migrated: "
        f"{result['dependency_analyses']}"
    )
    print(
        f"OpenVEX evidence links migrated: "
        f"{result['openvex_evidence_links']}"
    )
    print("SQLite source was left unchanged.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())