
"""Shared MongoDB connection helpers for ARENA."""
from __future__ import annotations

import os
import threading
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:
    pass

from pymongo import MongoClient
from pymongo.errors import PyMongoError

_client: MongoClient | None = None
_lock = threading.Lock()


def mongodb_enabled() -> bool:
    return bool(os.getenv("MONGODB_URI", "").strip())


def get_mongo_client() -> MongoClient:
    global _client

    uri = os.getenv("MONGODB_URI", "").strip()
    if not uri:
        raise RuntimeError("MONGODB_URI is not configured.")

    if _client is None:
        with _lock:
            if _client is None:
                _client = MongoClient(
                    uri,
                    appname="ARENA",
                    serverSelectionTimeoutMS=int(
                        os.getenv("MONGODB_SERVER_SELECTION_TIMEOUT_MS", "10000")
                    ),
                    connectTimeoutMS=10000,
                    socketTimeoutMS=20000,
                    retryWrites=True,
                )

    return _client


def get_database():
    name = os.getenv("MONGODB_DATABASE", "arena").strip() or "arena"
    return get_mongo_client()[name]


def ping_mongodb() -> bool:
    get_mongo_client().admin.command("ping")
    return True


def close_mongodb() -> None:
    global _client

    with _lock:
        if _client is not None:
            _client.close()
            _client = None
