import importlib
import os
import uuid

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient


@pytest.fixture
def client(monkeypatch):
    import mongodb_store

    if not os.getenv("MONGODB_URI", "").strip():
        pytest.skip("MONGODB_URI is required for MongoDB auth tests.")

    # Keep the database name below Atlas's 38-byte limit.
    test_database = f"arena_test_{uuid.uuid4().hex[:12]}"
    monkeypatch.setenv("MONGODB_DATABASE", test_database)

    mongodb_store.close_mongodb()

    import auth_service
    importlib.reload(auth_service)
    auth_service.initialize_auth_store()

    import auth_routes
    importlib.reload(auth_routes)

    app = FastAPI()
    app.include_router(auth_routes.router)

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        # Delete documents instead of dropping the database.
        # Atlas readWrite permissions allow this without dropDatabase.
        db = mongodb_store.get_database()

        for collection_name in db.list_collection_names():
            db[collection_name].delete_many({})

        mongodb_store.close_mongodb()


def test_register_login_and_current_user(client):
    response = client.post(
        "/arena/auth/register",
        json={
            "full_name": "Test User",
            "email": "test@example.com",
            "workspace_name": "Test Workspace",
            "password": "StrongPassword123",
        },
    )

    assert response.status_code == 201

    payload = response.json()

    assert payload["user"]["workspace_name"] == "Test Workspace"
    assert "password" not in payload["user"]

    headers = {
        "Authorization": f"Bearer {payload['token']}"
    }

    me_response = client.get(
        "/arena/auth/me",
        headers=headers,
    )

    assert me_response.status_code == 200
    assert me_response.json()["user"]["email"] == "test@example.com"

    login_response = client.post(
        "/arena/auth/login",
        json={
            "email": "TEST@example.com",
            "password": "StrongPassword123",
        },
    )

    assert login_response.status_code == 200


def test_rejects_duplicate_email_and_wrong_password(client):
    data = {
        "full_name": "Test User",
        "email": "test@example.com",
        "workspace_name": "Workspace",
        "password": "StrongPassword123",
    }

    first_registration = client.post(
        "/arena/auth/register",
        json=data,
    )

    assert first_registration.status_code == 201

    duplicate_registration = client.post(
        "/arena/auth/register",
        json=data,
    )

    assert duplicate_registration.status_code == 409

    wrong_password = client.post(
        "/arena/auth/login",
        json={
            "email": data["email"],
            "password": "WrongPassword123",
        },
    )

    assert wrong_password.status_code == 401


def test_rejects_weak_password_and_missing_token(client):
    data = {
        "full_name": "Test User",
        "email": "test@example.com",
        "workspace_name": "Workspace",
        "password": "weakpassword",
    }

    weak_password_response = client.post(
        "/arena/auth/register",
        json=data,
    )

    assert weak_password_response.status_code == 422

    missing_token_response = client.get(
        "/arena/auth/me",
    )

    assert missing_token_response.status_code == 401