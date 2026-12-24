"""Regression tests from the December 2026 security review."""
import io
import sqlite3

import pytest

from app import auth, extensions
from app.totp import get_totp, match_totp


@pytest.fixture(autouse=True)
def _reset_account_throttle():
    auth._failures.clear()
    yield


# ── headers ────────────────────────────────────────────────────
@pytest.mark.parametrize("path", ["/", "/sw.js", "/icons/icon-192.png", "/health", "/api/history", "/nope"])
def test_security_headers_on_every_response(client, path):
    _, _, h = client.req("GET", path)
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["Referrer-Policy"] == "no-referrer"
    assert "Access-Control-Allow-Origin" not in h
    assert "Python" not in h["Server"]


def test_api_and_reports_are_not_cached(client, make_user):
    u = make_user()
    assert client.req("GET", "/api/db/export", token=u["token"])[2]["Cache-Control"] == "no-store"


def test_hsts_only_behind_a_tls_proxy(client, monkeypatch):
    from app import server
    https = {"X-Forwarded-Proto": "https"}
    assert "Strict-Transport-Security" not in client.req("GET", "/", headers=https)[2]
    monkeypatch.setattr(server, "TRUST_PROXY", True)
    assert "Strict-Transport-Security" in client.req("GET", "/", headers=https)[2]


# ── sessions ───────────────────────────────────────────────────
def test_database_holds_no_usable_session_token(client, make_user):
    from app.database import DB_PATH
    u = make_user()
    with sqlite3.connect(DB_PATH) as c:
        stored = [r[0] for r in c.execute("SELECT token FROM sessions WHERE user_id=?", (u["id"],))]
    assert stored and u["token"] not in stored
    assert client.json("GET", "/api/history", token=stored[0])[0] == 401
    assert client.json("GET", "/api/history", token=u["token"])[0] == 200


def test_upgrade_ends_old_plaintext_sessions(client, make_user):
    from app.database import DB_PATH, migrate_db
    u = make_user()
    with sqlite3.connect(DB_PATH) as c:
        c.execute("PRAGMA user_version = 0")
    migrate_db()
    assert client.json("GET", "/api/history", token=u["token"])[0] == 401
    v = make_user()
    migrate_db()  # runs at every start; must only do this once
    assert client.json("GET", "/api/history", token=v["token"])[0] == 200


# ── passwords ──────────────────────────────────────────────────
def test_change_password_signs_out_other_devices(client, make_user):
    u = make_user()
    creds = {"email": u["email"], "password": u["password"]}
    other = client.json("POST", "/api/auth/login", creds)[1]["user"]["token"]
    change = lambda cur, new: client.json("POST", "/api/auth/password", {"current": cur, "new": new}, token=u["token"])[0]
    assert change("wrong-password", "New-passw0rd") == 400
    assert change(u["password"], "short") == 400
    assert change(u["password"], "New-passw0rd") == 200
    assert client.json("GET", "/api/history", token=other)[0] == 401
    assert client.json("GET", "/api/history", token=u["token"])[0] == 200
    assert client.json("POST", "/api/auth/login", creds)[0] == 401
    assert client.json("POST", "/api/auth/login", {**creds, "password": "New-passw0rd"})[0] == 200


def test_change_password_needs_a_session(client):
    assert client.json("POST", "/api/auth/password", {"current": "a", "new": "New-passw0rd"})[0] == 401


def test_account_is_throttled_across_addresses(monkeypatch, make_user):
    monkeypatch.setattr(auth, "MAX_FAILURES", 3)
    u = make_user()
    for i in range(3):
        assert not auth.login(u["email"], "wrong-password", f"203.0.113.{i}")[0]
    ok, msg, _ = auth.login(u["email"].upper(), u["password"], "203.0.113.99")
    assert not ok and msg == auth.LOCKED_MSG
    # An unknown address behaves the same, so the lock does not reveal who has an account
    for i in range(3):
        auth.login("ghost@example.test", "wrong-password", f"203.0.113.{i}")
    assert auth.login("ghost@example.test", "x", "203.0.113.99")[1] == auth.LOCKED_MSG


# ── 2FA ────────────────────────────────────────────────────────
def test_totp_code_signs_in_only_once(client, make_user):
    u = make_user()
    secret = client.json("POST", "/api/auth/2fa/setup", token=u["token"])[1]["secret"]
    client.json("POST", "/api/auth/2fa/verify", {"code": get_totp(secret)}, token=u["token"])
    code = get_totp(secret)

    def sign_in():
        ch = client.json("POST", "/api/auth/login", {"email": u["email"], "password": u["password"]})[1]["challenge"]
        return client.json("POST", "/api/auth/2fa/verify", {"challenge": ch, "code": code})[0]
    assert sign_in() == 200
    assert sign_in() == 400


def test_odd_totp_input_is_rejected():
    for code in ("", "12345", "٠١٢٣٤٥", "abcdef", None):
        assert match_totp("JBSWY3DPEHPK3PXP", code) is None


def test_2fa_disable_is_rate_limited(client, make_user):
    u = make_user()
    codes = [client.json("POST", "/api/auth/2fa/disable", {"code": "000000"}, token=u["token"])[0] for _ in range(25)]
    assert codes[0] == 400 and codes[-1] == 429


# ── input validation ───────────────────────────────────────────
@pytest.mark.parametrize("path,body", [
    ("/api/auth/login", {"email": 1, "password": ["x"]}),
    ("/api/auth/register", {"email": {"a": 1}, "password": "Passw0rd!x", "name": "zz"}),
    ("/api/auth/register", {"email": "a@b.cc", "password": "p" * 300, "name": "zz"}),
    ("/api/analyze", {"text": 5}),
    ("/api/analyze", {"text": "\ud800"}),
    ("/api/compare", {"text_a": [], "text_b": "x"}),
    ("/api/encrypt", {"secret": 1, "cover": "x", "password": "p"}),
    ("/api/ml/sample", {"text": "x", "label": "abc"}),
    ("/api/ml/sample", {"text": "x", "label": 7}),
    ("/api/batch/submit", {"documents": "abc"}),
    ("/api/settings", {"name": ""}),
    ("/api/settings", {"theme": "<script>"}),
    ("/api/alerts/settings", {"smtp_port": "abc"}),
    ("/api/alerts/settings", {"smtp_port": 22}),
    ("/api/alerts/settings", {"threshold": "nan"}),
    ("/api/alerts/settings", {"to_email": "a@b.cc\nBcc: x@y.zz"}),
])
def test_bad_input_is_a_400(client, make_user, path, body):
    u = make_user()
    code, out = client.json("POST", path, body, token=u["token"])
    assert code == 400 and out["error"]


def test_broken_json_is_a_400(client):
    assert client.req("POST", "/api/auth/login", raw=b"{nope")[0] == 400
    assert client.req("POST", "/api/auth/login", raw=b"[1]")[0] == 400


def test_errors_do_not_leak_internals(client, make_user, monkeypatch):
    from app import server
    def boom(*a): raise RuntimeError("secret /data/path")
    monkeypatch.setattr(server, "compare_texts", boom)
    monkeypatch.setattr(server, "run_analysis", boom)
    u = make_user()
    for path, body in (("/api/compare", {"text_a": "a", "text_b": "b"}), ("/api/analyze", {"text": "a"})):
        code, raw, _ = client.req("POST", path, body, token=u["token"])
        assert code == 500 and b"secret" not in raw


# ── alerts, uploads, training ──────────────────────────────────
def test_alert_settings_roundtrip(client, make_user):
    u = make_user()
    cfg = {"enabled": 1, "smtp_host": "smtp.example.com", "smtp_port": 587, "smtp_user": "me@example.com",
           "smtp_pass": "hunter2", "to_email": "me@example.com", "threshold": 0.5}
    assert client.json("POST", "/api/alerts/settings", cfg, token=u["token"])[0] == 200
    out = client.json("GET", "/api/alerts/settings", token=u["token"])[1]
    assert out["smtp_host"] == "smtp.example.com" and out["smtp_pass"] == "***" and out["threshold"] == 0.5


@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:127.0.0.1", "localhost"])
def test_hosted_server_does_not_mail_internal_addresses(monkeypatch, host):
    monkeypatch.setenv("ATSP_TRUST_PROXY", "1")
    monkeypatch.setattr(extensions.socket, "create_connection", lambda *a, **k: pytest.fail("connected"))
    with pytest.raises(OSError, match="not public"):
        extensions._SafeSMTP(host, 25, timeout=2)


def test_huge_image_is_refused_before_decoding():
    Image = pytest.importorskip("PIL.Image")
    pytest.importorskip("pytesseract")
    buf = io.BytesIO()
    Image.new("1", (8000, 6000)).save(buf, "PNG")
    ok, msg = extensions.ocr_image(buf.getvalue())
    assert not ok and "too large" in msg
    ok, msg = extensions.ocr_image(b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 10 10\n")
    assert not ok and "Unsupported" in msg


def test_only_one_training_run_at_a_time(monkeypatch):
    from app import ml_training
    monkeypatch.setattr(ml_training, "get_sample_stats", lambda: {"total": 50, "stego": 25, "clean": 25})
    with ml_training._train_slot:
        ok, msg, _ = ml_training.start_training("nobody")
    assert not ok and "already in progress" in msg
