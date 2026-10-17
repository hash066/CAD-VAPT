from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PNG_1X1 = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\x0f\x00"
    b"\x00\x01\x01\x00\x05\x18\xd8N\x00\x00\x00\x00IEND\xaeB`\x82"
)


class ApiClient:
    def __init__(self, inner, upload_root: Path | None = None) -> None:
        self.inner = inner
        self.upload_root = upload_root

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
    base = os.environ.get("A3_BASE_URL")
    if base:
        with httpx.Client(base_url=base.rstrip("/"), timeout=15.0) as session:
            yield ApiClient(session)
        return
    from fastapi.testclient import TestClient

    from app.main import create_app

    tmp = tempfile.TemporaryDirectory(prefix="a3-uploads-")
    application = create_app(
        db_path=":memory:",
        jwt_secret="SUPER_SECRET_JWT_KEY_DO_NOT_LEAK",
        upload_root=tmp.name,
    )
    with TestClient(application) as session:
        yield ApiClient(session, Path(tmp.name))
    tmp.cleanup()


@pytest.fixture
def alice(client: ApiClient) -> str:
    return client.login("alice", "alicepass")


@pytest.fixture
def admin(client: ApiClient) -> str:
    return client.login("admin", "adminpass")
