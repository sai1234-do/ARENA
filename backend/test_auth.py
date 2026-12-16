import importlib
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

import auth_service


def make_client(tmp_path, monkeypatch):
    monkeypatch.setattr(auth_service, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(auth_service, "DATABASE_PATH", tmp_path / "accounts.sqlite3")
    monkeypatch.setattr(auth_service, "SECRET_PATH", tmp_path / ".secret")
    auth_service.initialize_auth_store()
    import auth_routes
    importlib.reload(auth_routes)
    app = FastAPI()
    app.include_router(auth_routes.router)
    return TestClient(app)


def test_register_login_and_current_user(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    response = client.post("/arena/auth/register", json={
        "full_name": "Test User", "email": "test@example.com",
        "workspace_name": "Test Workspace", "password": "StrongPassword123",
    })
    assert response.status_code == 201
    payload = response.json()
    assert payload["user"]["workspace_name"] == "Test Workspace"
    assert "password" not in payload["user"]

    headers = {"Authorization": f"Bearer {payload['token']}"}
    assert client.get("/arena/auth/me", headers=headers).json()["user"]["email"] == "test@example.com"
    assert client.post("/arena/auth/login", json={"email": "TEST@example.com", "password": "StrongPassword123"}).status_code == 200


def test_rejects_duplicate_email_and_wrong_password(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    data = {"full_name": "Test User", "email": "test@example.com", "workspace_name": "Workspace", "password": "StrongPassword123"}
    assert client.post("/arena/auth/register", json=data).status_code == 201
    assert client.post("/arena/auth/register", json=data).status_code == 409
    assert client.post("/arena/auth/login", json={"email": data["email"], "password": "WrongPassword123"}).status_code == 401


def test_rejects_weak_password_and_missing_token(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    data = {"full_name": "Test User", "email": "test@example.com", "workspace_name": "Workspace", "password": "weakpassword"}
    assert client.post("/arena/auth/register", json=data).status_code == 422
    assert client.get("/arena/auth/me").status_code == 401
