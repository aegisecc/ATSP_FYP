"""
Shared fixtures. The app's data directories are redirected to a temp folder
*before* any app module is imported, so tests never touch ~/.atsp.
"""
import json
import os
import socket
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

import pytest

_TMP = tempfile.mkdtemp(prefix="atsp_test_")
os.environ["ATSP_DATA_HOME"] = str(Path(_TMP) / "data")
os.environ["ATSP_REPORTS_DIR"] = str(Path(_TMP) / "reports")
os.environ["ATSP_MODELS_DIR"] = str(Path(_TMP) / "models")
os.environ.pop("ATSP_TRUST_PROXY", None)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
SAMPLES = ROOT / "samples"


def sample(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


@pytest.fixture(scope="session")
def server():
    from app.database import init_db, migrate_db, DB_PATH
    from app.logger_setup import setup_logging
    from app.server import start_server
    init_db()
    migrate_db()
    setup_logging(DB_PATH, level="INFO")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = start_server("127.0.0.1", port)
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()


class Client:
    def __init__(self, base):
        self.base = base

    def req(self, method, path, body=None, token=None, headers=None, raw=None):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        h = {"Content-Type": "application/json", **(headers or {})}
        if token:
            h["Authorization"] = "Bearer " + token
        r = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers)

    def json(self, method, path, body=None, token=None, **kw):
        code, raw, _ = self.req(method, path, body, token, **kw)
        try:
            return code, json.loads(raw)
        except ValueError:
            return code, raw


@pytest.fixture(scope="session")
def client(server):
    return Client(server)


_counter = [0]


@pytest.fixture
def make_user(client):
    """Register a fresh user; returns its session dict (with token)."""
    def _make(name=None):
        _counter[0] += 1
        n = name or f"user{_counter[0]}"
        code, body = client.json("POST", "/api/auth/register",
                                 {"email": f"{n}@example.test", "password": "Passw0rd!x",
                                  "name": n})
        assert code == 201, body
        u = body["user"]
        u["password"] = "Passw0rd!x"
        return u
    return _make


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    """Every test starts with an empty per-IP limiter (all traffic is 127.0.0.1)."""
    from app import server as srv
    with srv._RL_LOCK:
        srv._RL.clear()
    yield
