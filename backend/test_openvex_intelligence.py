import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import openvex_intelligence as vex
from auth_routes import current_user


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(vex, "DB_PATH", tmp_path / "openvex_test.sqlite3")
    app = FastAPI()
    app.include_router(vex.router)
    app.dependency_overrides[current_user] = lambda: {
        "user_id": "user-a", "workspace_id": "workspace-a",
        "email": "author@example.test", "full_name": "Test Author",
    }
    return TestClient(app)


def valid_payload():
    return {
        "title": "API Service VEX",
        "statements": [{
            "vulnerability": {"name": "CVE-2026-12345"},
            "products": [{"@id": "pkg:pypi/requests@2.31.0"}],
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path",
            "status_notes": "Reviewed against the deployed product configuration.",
        }],
    }


def test_create_document_is_valid_openvex_and_persists_revision(client):
    response = client.post("/arena/openvex/documents", json=valid_payload())
    assert response.status_code == 201, response.text
    body = response.json()
    doc = body["document"]["openvex"]
    assert doc["@context"] == vex.OPENVEX_CONTEXT
    assert doc["author"] == "author@example.test"
    assert doc["version"] == 1
    assert doc["statements"][0]["products"][0]["@id"] == "pkg:pypi/requests@2.31.0"
    document_id = body["document"]["document_id"]
    detail = client.get(f"/arena/openvex/documents/{document_id}")
    assert detail.status_code == 200
    assert len(detail.json()["revisions"]) == 1
    assert client.get(f"/arena/openvex/documents/{document_id}/validate").status_code == 405
    assert client.post(f"/arena/openvex/documents/{document_id}/validate").json()["valid"] is True


def test_not_affected_requires_justification_or_impact_statement(client):
    payload = valid_payload()
    payload["statements"][0].pop("justification")
    response = client.post("/arena/openvex/documents", json=payload)
    assert response.status_code == 422


def test_affected_requires_action_statement(client):
    payload = valid_payload()
    payload["statements"][0]["status"] = "affected"
    payload["statements"][0].pop("justification")
    response = client.post("/arena/openvex/documents", json=payload)
    assert response.status_code == 422


def test_update_increments_version_and_keeps_revision_history(client):
    created = client.post("/arena/openvex/documents", json=valid_payload()).json()["document"]
    document_id = created["document_id"]
    payload = valid_payload()
    payload["title"] = "API Service VEX Updated"
    payload["change_note"] = "Clarified analysis"
    updated = client.put(f"/arena/openvex/documents/{document_id}", json=payload)
    assert updated.status_code == 200, updated.text
    assert updated.json()["document"]["version"] == 2
    history = client.get(f"/arena/openvex/documents/{document_id}/revisions").json()["revisions"]
    assert [r["version"] for r in history] == [2, 1]


def test_duplicate_creates_new_draft_document(client):
    created = client.post("/arena/openvex/documents", json=valid_payload()).json()["document"]
    duplicate = client.post(f"/arena/openvex/documents/{created['document_id']}/duplicate")
    assert duplicate.status_code == 201
    assert duplicate.json()["document_id"] != created["document_id"]
    assert duplicate.json()["state"] == "DRAFT"


def test_workspace_isolation_returns_not_found(client):
    created = client.post("/arena/openvex/documents", json=valid_payload()).json()["document"]
    # Change the authenticated workspace after creation.
    app = client.app
    app.dependency_overrides[current_user] = lambda: {
        "user_id": "user-b", "workspace_id": "workspace-b", "email": "other@example.test"
    }
    response = client.get(f"/arena/openvex/documents/{created['document_id']}")
    assert response.status_code == 404
