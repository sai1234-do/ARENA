"""MongoDB-backed workspace storage accounting and Free-plan quota enforcement."""
from __future__ import annotations

import os
from pathlib import Path
from threading import Lock
from typing import Any

from pymongo import ASCENDING
from mongodb_store import get_database, get_mongo_client

FREE_LIMIT_BYTES = 300 * 1024 * 1024
_INDEX_LOCK = Lock()
_INDEXES_READY = False


def _collections():
    global _INDEXES_READY
    db = get_database()
    assets = db["workspace_storage_assets"]
    states = db["workspace_storage_state"]
    if not _INDEXES_READY:
        with _INDEX_LOCK:
            if not _INDEXES_READY:
                assets.create_index("asset_id", unique=True, name="uq_storage_asset_id")
                assets.create_index(
                    [("workspace_id", ASCENDING), ("asset_type", ASCENDING)],
                    name="idx_storage_workspace_type",
                )
                _INDEXES_READY = True
    return assets, states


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


def _asset_size(asset: dict) -> int:
    return (
        directory_size(asset.get("path"))
        if asset.get("path")
        else max(0, int(asset.get("stored_bytes") or 0))
    )


def _usage_payload(used: int, breakdown: dict[str, int]) -> dict[str, Any]:
    return {
        "plan": "FREE",
        "limit_bytes": FREE_LIMIT_BYTES,
        "used_bytes": used,
        "remaining_bytes": max(0, FREE_LIMIT_BYTES - used),
        "usage_percent": round(min(100, used / FREE_LIMIT_BYTES * 100), 2),
        "breakdown": breakdown,
    }


def get_workspace_usage(workspace_id: str) -> dict[str, Any]:
    if not workspace_id:
        raise ValueError("Workspace is required.")
    assets, _ = _collections()
    used = 0
    breakdown: dict[str, int] = {}
    for asset in assets.find({"workspace_id": str(workspace_id)}, {"_id": 0}):
        amount = _asset_size(asset)
        used += amount
        kind = str(asset.get("asset_type") or "other")
        breakdown[kind] = breakdown.get(kind, 0) + amount
    return _usage_payload(used, breakdown)


def _register_asset(
    workspace_id: str,
    asset_id: str,
    asset_type: str,
    *,
    path: str | None,
    amount: int,
) -> dict[str, Any]:
    if not workspace_id or not asset_id or not asset_type:
        raise ValueError("Workspace, asset ID and asset type are required.")

    assets, states = _collections()
    workspace_id = str(workspace_id)
    asset_id = str(asset_id)
    asset_type = str(asset_type)
    amount = max(0, int(amount))
    client = get_mongo_client()

    # Create the serialization document before opening the transaction. Every
    # quota mutation writes this same workspace document, so concurrent app
    # instances conflict and MongoDB retries one transaction instead of
    # allowing two uploads to spend the same remaining quota.
    states.update_one(
        {"_id": workspace_id},
        {"$setOnInsert": {"revision": 0}},
        upsert=True,
    )

    def apply(session):
        states.update_one(
            {"_id": workspace_id},
            {"$inc": {"revision": 1}},
            session=session,
        )

        rows = list(assets.find({"workspace_id": workspace_id}, {"_id": 0}, session=session))
        used = 0
        breakdown: dict[str, int] = {}
        for row in rows:
            actual = _asset_size(row)
            used += actual
            kind = str(row.get("asset_type") or "other")
            breakdown[kind] = breakdown.get(kind, 0) + actual
            if row.get("path") and int(row.get("stored_bytes") or 0) != actual:
                assets.update_one(
                    {"asset_id": row["asset_id"]},
                    {"$set": {"stored_bytes": actual}},
                    session=session,
                )

        existing = assets.find_one({"asset_id": asset_id}, {"_id": 0}, session=session)
        old_size = (
            _asset_size(existing)
            if existing and existing.get("workspace_id") == workspace_id
            else 0
        )
        old_type = str(existing.get("asset_type") or "other") if old_size and existing else None
        if used - old_size + amount > FREE_LIMIT_BYTES:
            return {
                "accepted": False,
                "used_bytes": used,
                "incoming_bytes": amount,
                "limit_bytes": FREE_LIMIT_BYTES,
                "remaining_bytes": max(0, FREE_LIMIT_BYTES - used),
            }

        assets.replace_one(
            {"asset_id": asset_id},
            {
                "asset_id": asset_id,
                "workspace_id": workspace_id,
                "asset_type": asset_type,
                "path": path,
                "stored_bytes": amount,
            },
            upsert=True,
            session=session,
        )
        if old_type:
            breakdown[old_type] = max(0, breakdown.get(old_type, 0) - old_size)
            if not breakdown[old_type]:
                breakdown.pop(old_type, None)
        breakdown[asset_type] = breakdown.get(asset_type, 0) + amount
        return {"accepted": True, **_usage_payload(used - old_size + amount, breakdown)}

    with client.start_session() as session:
        return session.with_transaction(apply)


def register_directory(
    workspace_id: str,
    asset_id: str,
    asset_type: str,
    path: str | Path,
) -> dict[str, Any]:
    """Atomically account a persisted directory; reject over-quota assets."""
    resolved = str(Path(path).resolve())
    return _register_asset(
        workspace_id,
        asset_id,
        asset_type,
        path=resolved,
        amount=directory_size(resolved),
    )


def register_bytes(
    workspace_id: str,
    asset_id: str,
    asset_type: str,
    amount: int,
) -> dict[str, Any]:
    """Atomically account a bytes-only asset such as a saved analysis report."""
    return _register_asset(
        workspace_id,
        asset_id,
        asset_type,
        path=None,
        amount=max(0, int(amount)),
    )


def remove_asset(workspace_id: str, asset_id: str) -> None:
    if not workspace_id or not asset_id:
        return
    assets, states = _collections()
    workspace_id = str(workspace_id)
    client = get_mongo_client()

    states.update_one(
        {"_id": workspace_id},
        {"$setOnInsert": {"revision": 0}},
        upsert=True,
    )

    def remove(session):
        states.update_one(
            {"_id": workspace_id},
            {"$inc": {"revision": 1}},
            session=session,
        )
        assets.delete_one(
            {"workspace_id": workspace_id, "asset_id": str(asset_id)},
            session=session,
        )

    with client.start_session() as session:
        session.with_transaction(remove)
