"""Workspace-scoped storage accounting and Free-plan quota enforcement."""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parent
DB_PATH = BACKEND_DIR / "workspace" / "arena_usage.sqlite3"
FREE_LIMIT_BYTES = 300 * 1024 * 1024


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=20)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("""CREATE TABLE IF NOT EXISTS workspace_storage_assets (
        asset_id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        asset_type TEXT NOT NULL,
        path TEXT,
        stored_bytes INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""")
    con.execute("CREATE INDEX IF NOT EXISTS idx_usage_workspace ON workspace_storage_assets(workspace_id)")
    return con


def directory_size(path: str | Path) -> int:
    root = Path(path)
    if not root.exists():
        return 0
    total = 0
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if not (Path(base) / d).is_symlink()]
        for name in files:
            item = Path(base) / name
            try:
                if not item.is_symlink() and item.is_file():
                    total += item.stat().st_size
            except OSError:
                continue
    return total


def _current_usage(con: sqlite3.Connection, workspace_id: str) -> tuple[int, dict[str, int]]:
    rows = con.execute(
        "SELECT asset_id, asset_type, path, stored_bytes FROM workspace_storage_assets WHERE workspace_id=?",
        (workspace_id,),
    ).fetchall()
    total = 0
    breakdown: dict[str, int] = {}
    for row in rows:
        amount = directory_size(row["path"]) if row["path"] else int(row["stored_bytes"] or 0)
        total += amount
        breakdown[row["asset_type"]] = breakdown.get(row["asset_type"], 0) + amount
    return total, breakdown


def get_workspace_usage(workspace_id: str) -> dict[str, Any]:
    if not workspace_id:
        raise ValueError("Workspace is required.")
    con = _connect()
    try:
        used, breakdown = _current_usage(con, workspace_id)
    finally:
        con.close()
    return {
        "plan": "FREE",
        "limit_bytes": FREE_LIMIT_BYTES,
        "used_bytes": used,
        "remaining_bytes": max(0, FREE_LIMIT_BYTES - used),
        "usage_percent": round(min(100, used / FREE_LIMIT_BYTES * 100), 2),
        "breakdown": breakdown,
    }


def register_directory(workspace_id: str, asset_id: str, asset_type: str, path: str | Path) -> dict[str, Any]:
    """Atomically account a persisted directory; reject and roll back over-quota assets."""
    size = directory_size(path)
    con = _connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        current, _ = _current_usage(con, workspace_id)
        existing = con.execute(
            "SELECT path FROM workspace_storage_assets WHERE workspace_id=? AND asset_id=?",
            (workspace_id, asset_id),
        ).fetchone()
        old_size = directory_size(existing["path"]) if existing and existing["path"] else 0
        if current - old_size + size > FREE_LIMIT_BYTES:
            con.rollback()
            return {"accepted": False, "used_bytes": current, "incoming_bytes": size,
                    "limit_bytes": FREE_LIMIT_BYTES,
                    "remaining_bytes": max(0, FREE_LIMIT_BYTES - current)}
        con.execute("""INSERT INTO workspace_storage_assets(asset_id,workspace_id,asset_type,path,stored_bytes)
            VALUES(?,?,?,?,?) ON CONFLICT(asset_id) DO UPDATE SET
            workspace_id=excluded.workspace_id, asset_type=excluded.asset_type,
            path=excluded.path, stored_bytes=excluded.stored_bytes, updated_at=CURRENT_TIMESTAMP""",
            (asset_id, workspace_id, asset_type, str(Path(path).resolve()), size))
        con.commit()
        return {"accepted": True, **get_workspace_usage(workspace_id)}
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def register_bytes(workspace_id: str, asset_id: str, asset_type: str, amount: int) -> dict[str, Any]:
    amount = max(0, int(amount))
    con = _connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        current, _ = _current_usage(con, workspace_id)
        old = con.execute(
            "SELECT stored_bytes FROM workspace_storage_assets WHERE workspace_id=? AND asset_id=?",
            (workspace_id, asset_id),
        ).fetchone()
        old_size = int(old["stored_bytes"]) if old else 0
        if current - old_size + amount > FREE_LIMIT_BYTES:
            con.rollback()
            return {"accepted": False, "used_bytes": current, "incoming_bytes": amount,
                    "limit_bytes": FREE_LIMIT_BYTES,
                    "remaining_bytes": max(0, FREE_LIMIT_BYTES-current)}
        con.execute("""INSERT INTO workspace_storage_assets(asset_id,workspace_id,asset_type,path,stored_bytes)
            VALUES(?,?,?,NULL,?) ON CONFLICT(asset_id) DO UPDATE SET
            workspace_id=excluded.workspace_id, asset_type=excluded.asset_type,
            path=NULL, stored_bytes=excluded.stored_bytes, updated_at=CURRENT_TIMESTAMP""",
            (asset_id, workspace_id, asset_type, amount))
        con.commit()
        return {"accepted": True, **get_workspace_usage(workspace_id)}
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def remove_asset(workspace_id: str, asset_id: str) -> None:
    con = _connect()
    try:
        con.execute("DELETE FROM workspace_storage_assets WHERE workspace_id=? AND asset_id=?",
                    (workspace_id, asset_id))
        con.commit()
    finally:
        con.close()
