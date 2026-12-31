"""Regression checks for ARENA's MongoDB storage migration."""
from pathlib import Path


BACKEND = Path(__file__).resolve().parent


def _source(name: str) -> str:
    return (BACKEND / name).read_text(encoding="utf-8")


def test_assessment_store_uses_mongodb_and_preserves_workspace_filters():
    source = _source("assessment_store.py")
    assert "from mongodb_store import get_database" in source
    assert "find_one_and_update" in source  # globally increasing event cursor
    assert '"workspace_id": str(workspace_id)' in source
    assert "recover_interrupted_assessments" in source
    assert "sqlite3" not in source


def test_workspace_quota_updates_are_serialized_in_mongodb_transactions():
    source = _source("workspace_usage.py")
    assert "with client.start_session() as session" in source
    assert "session.with_transaction(apply)" in source
    assert 'states.update_one(' in source and '"$inc": {"revision": 1}' in source
    assert "FREE_LIMIT_BYTES = 300 * 1024 * 1024" in source
    assert "sqlite3" not in source


def test_engineering_intelligence_persistence_is_workspace_scoped():
    source = _source("engineering_intelligence.py")
    assert 'db["engineering_intelligence_runs"]' in source
    assert 'db["engineering_project_index_cache"]' in source
    assert '{"run_id": run_id, "workspace_id": _workspace(user)}' in source
    assert '.skip(50)' in source
    assert "sqlite3" not in source


def test_mongodb_driver_is_already_declared_as_runtime_dependency():
    requirements = (BACKEND / "requirements.txt").read_text(encoding="utf-8-sig")
    assert "pymongo>=4.9,<5.0" in requirements
