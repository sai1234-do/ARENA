"""Idempotently migrate ARENA SQLite data into MongoDB Atlas.

Run from backend:
  python migrate_sqlite_to_mongodb.py --source workspace --dry-run
  python migrate_sqlite_to_mongodb.py --source workspace --apply

The active GitHub DB is imported; github_integration.backup.sqlite3 is
intentionally skipped to avoid importing stale duplicate OAuth records.
SQLite files are never modified or deleted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from pymongo import ASCENDING

from pathlib import Path
from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parent
load_dotenv(BACKEND_DIR / ".env", override=False)

def _json_safe(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"__bytes_hex__": value.hex()}
    return value


def _stable_id(database: str, table: str, row: dict) -> str:
    payload = json.dumps(
        {"database": database, "table": table, "row": row},
        sort_keys=True, separators=(",", ":"), default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def migrate(source: Path, apply: bool) -> dict:
    from mongodb_store import get_database, ping_mongodb

    db = get_database()
    if apply:
        ping_mongodb()
        db.arena_users.create_index([("email", ASCENDING)], unique=True, name="uq_arena_users_email")
        db.arena_workspaces.create_index([("owner_user_id", ASCENDING)], unique=True, name="uq_workspace_owner")
        db.arena_workspace_members.create_index([("user_id", ASCENDING)], unique=True, name="uq_workspace_member_user")
        db.arena_workspace_invitations.create_index([("token_hash", ASCENDING)], unique=True, name="uq_invitation_token")

    report: dict[str, Any] = {"mode": "apply" if apply else "dry-run", "databases": {}, "total_rows": 0}
    db_files = sorted(
    path for path in source.glob("*.sqlite3")
    if path.is_file()
)
    for path in db_files:
        if path.name.endswith(".backup.sqlite3") or "backup" in path.name.lower():
            report["databases"][path.name] = {"skipped": "stale backup"}
            continue
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        connection.row_factory = sqlite3.Row
        tables = [r["name"] for r in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )]
        db_report = {}
        for table in tables:
            rows = [dict(row) for row in connection.execute(f'SELECT * FROM "{table}"')]
            count = len(rows)
            db_report[table] = count
            report["total_rows"] += count
            if not apply or not rows:
                continue
            if path.name == "arena_accounts.sqlite3":
                if table == "arena_users":
                    collection = db.arena_users
                    for row in rows:
                        row["_id"] = row["user_id"]
                        collection.replace_one({"_id": row["_id"]}, row, upsert=True)
                elif table == "arena_workspaces":
                    collection = db.arena_workspaces
                    for row in rows:
                        row["_id"] = row["workspace_id"]
                        collection.replace_one({"_id": row["_id"]}, row, upsert=True)
                elif table == "arena_workspace_members":
                    collection = db.arena_workspace_members
                    for row in rows:
                        row["_id"] = f'{row["workspace_id"]}:{row["user_id"]}'
                        collection.replace_one({"_id": row["_id"]}, row, upsert=True)
                elif table == "arena_workspace_invitations":
                    collection = db.arena_workspace_invitations
                    for row in rows:
                        row["_id"] = row["invitation_id"]
                        collection.replace_one({"_id": row["_id"]}, row, upsert=True)
                else:
                    _archive_rows(db, path.stem, table, rows)
            else:
                _archive_rows(db, path.stem, table, rows)
        connection.close()
        report["databases"][path.name] = db_report

    if apply:
        # Ensure legacy owners have a member record if the source DB lacked one.
        for workspace in db.arena_workspaces.find({}, {"workspace_id": 1, "owner_user_id": 1, "created_at": 1}):
            if workspace.get("workspace_id") and workspace.get("owner_user_id"):
                member_id = f'{workspace["workspace_id"]}:{workspace["owner_user_id"]}'
                db.arena_workspace_members.update_one(
                    {"_id": member_id},
                    {"$setOnInsert": {
                        "_id": member_id, "workspace_id": workspace["workspace_id"],
                        "user_id": workspace["owner_user_id"], "role": "owner",
                        "created_at": workspace.get("created_at", ""),
                    }},
                    upsert=True,
                )
        report["mongo_counts"] = {
            name: db[name].count_documents({})
            for name in ("arena_users", "arena_workspaces", "arena_workspace_members",
                         "arena_workspace_invitations")
        }
    return report


def _archive_rows(db, database: str, table: str, rows: list[dict]) -> None:
    collection = db[f"legacy_{database}_{table}"]
    for original in rows:
        row = {k: _json_safe(v) for k, v in original.items()}
        row["_id"] = _stable_id(database, table, row)
        collection.replace_one({"_id": row["_id"]}, row, upsert=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", default="workspace", help="Directory containing ARENA SQLite files")
    parser.add_argument("--apply", action="store_true", help="Write records to MongoDB (otherwise dry-run)")
    parser.add_argument("--dry-run", action="store_true", help="Explicitly run without writing")
    args = parser.parse_args()
    if not os.getenv("MONGODB_URI", "").strip():
        raise SystemExit("MONGODB_URI is missing. Add it to backend/.env or the environment.")
    result = migrate(Path(args.source).resolve(), apply=args.apply and not args.dry_run)
    print(json.dumps(result, indent=2, default=str))


if __name__ == "__main__":
    main()
