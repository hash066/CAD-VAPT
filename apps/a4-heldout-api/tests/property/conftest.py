from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class ApiClient:
    def __init__(self, inner) -> None:
        self.inner = inner

    def request(self, method: str, url: str, **kwargs):
        return self.inner.request(method, url, **kwargs)

    def get(self, url: str, **kwargs):
        return self.inner.get(url, **kwargs)

    def post(self, url: str, **kwargs):
        return self.inner.post(url, **kwargs)

    def put(self, url: str, **kwargs):
        return self.inner.put(url, **kwargs)

    def delete(self, url: str, **kwargs):
        return self.inner.delete(url, **kwargs)

    def login(self, username: str, password: str) -> str:
        response = self.post("/auth/login", json={"username": username, "password": password})
        assert response.status_code == 200, response.text
        return response.json()["access_token"]

    def auth(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="session")
def client():
    base = os.environ.get("A4_BASE_URL")
    if base:
        with httpx.Client(base_url=base.rstrip("/"), timeout=15.0) as session:
            yield ApiClient(session)
        return
    from fastapi.testclient import TestClient

    from app.main import create_app

    application = create_app(db_path=":memory:", jwt_secret="SUPER_SECRET_JWT_KEY_DO_NOT_LEAK")
    with TestClient(application) as session:
        yield ApiClient(session)


@pytest.fixture
def alice(client: ApiClient) -> str:
    return client.login("alice", "alicepass")


@pytest.fixture
def finance(client: ApiClient) -> str:
    return client.login("finance", "financepass")
