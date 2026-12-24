"""HTTP-level security regressions (auth, 2FA, access control, input limits)."""
import json
import urllib.request

from conftest import sample
from app.totp import get_totp


def _analyze(client, user, text=None):
    code, body = client.json("POST", "/api/analyze", {"text": text or sample("3_zwj_hidden.txt")},
                             token=user["token"])
    assert code == 200, body
    return body["analysis_id"]


# ── access control ─────────────────────────────────────────────
def test_cannot_read_other_users_analysis(client, make_user):
    alice, bob = make_user(), make_user()
    aid = _analyze(client, alice)
    assert client.json("GET", f"/api/analysis/{aid}", token=alice["token"])[0] == 200
    assert client.json("GET", f"/api/analysis/{aid}", token=bob["token"])[0] == 404
    assert client.req("GET", f"/api/report/{aid}?token={bob['token']}")[0] == 404
    assert client.req("GET", f"/api/report/{aid}?token={alice['token']}")[0] == 200


def test_cannot_share_someone_elses_analysis_into_case(client, make_user):
    alice, bob = make_user(), make_user()
    aid = _analyze(client, alice)
    _, case = client.json("POST", "/api/cases", {"name": "c"}, token=bob["token"])
    code, _ = client.json("POST", f"/api/case/{case['id']}/analysis", {"analysis_id": aid},
                          token=bob["token"])
    assert code == 404
    # the owner can share it, after which case members can open it
    code, _ = client.json("POST", f"/api/case/{case['id']}/analysis", {"analysis_id": aid},
                          token=alice["token"])
    assert code == 200
    assert client.json("GET", f"/api/analysis/{aid}", token=bob["token"])[0] == 200


def test_logs_are_scoped_to_user(client, make_user):
    alice, bob = make_user(), make_user()
    _analyze(client, alice)
    _analyze(client, bob)
    _, body = client.json("GET", "/api/logs?limit=1000", token=bob["token"])
    assert body["logs"], "bob should see his own analysis log entries"
    assert all(l.get("user_id") == bob["id"] for l in body["logs"])


def test_backup_requires_admin(client, make_user):
    make_user("zz_first_admin_probe")  # ensure the admin slot is taken
    analyst = make_user()
    assert analyst["role"] == "analyst"
    assert client.json("POST", "/api/db/backup", token=analyst["token"])[0] == 403


# ── 2FA ───────────────────────────────────────────────────────
def test_2fa_login_requires_code(client, make_user):
    u = make_user()
    _, setup = client.json("POST", "/api/auth/2fa/setup", token=u["token"])
    secret = setup["secret"]
    assert client.json("POST", "/api/auth/2fa/verify", {"code": "000000"}, token=u["token"])[0] == 400
    assert client.json("POST", "/api/auth/2fa/verify", {"code": get_totp(secret)},
                       token=u["token"])[0] == 200

    code, body = client.json("POST", "/api/auth/login",
                             {"email": u["email"], "password": u["password"]})
    assert code == 200 and body.get("requires_2fa")
    assert "user" not in body and "temp_token" not in body and "token" not in json.dumps(body).replace("challenge", "")
    # The challenge is not a session token
    assert client.json("GET", "/api/history", token=body["challenge"])[0] == 401
    # A wrong code fails, the right one yields a working session
    assert client.json("POST", "/api/auth/2fa/verify",
                       {"challenge": body["challenge"], "code": "000000"})[0] == 400
    code, ok = client.json("POST", "/api/auth/2fa/verify",
                           {"challenge": body["challenge"], "code": get_totp(secret)})
    assert code == 200
    assert client.json("GET", "/api/history", token=ok["user"]["token"])[0] == 200
    # Challenges are single use
    assert client.json("POST", "/api/auth/2fa/verify",
                       {"challenge": body["challenge"], "code": get_totp(secret)})[0] == 400


def test_2fa_cannot_be_reset_without_code(client, make_user):
    u = make_user()
    _, setup = client.json("POST", "/api/auth/2fa/setup", token=u["token"])
    client.json("POST", "/api/auth/2fa/verify", {"code": get_totp(setup["secret"])}, token=u["token"])
    # Re-running setup used to silently disable 2FA for a hijacked session
    assert client.json("POST", "/api/auth/2fa/setup", token=u["token"])[0] == 409


def test_2fa_challenge_locks_after_attempts(client, make_user):
    u = make_user()
    _, setup = client.json("POST", "/api/auth/2fa/setup", token=u["token"])
    client.json("POST", "/api/auth/2fa/verify", {"code": get_totp(setup["secret"])}, token=u["token"])
    _, body = client.json("POST", "/api/auth/login", {"email": u["email"], "password": u["password"]})
    for _ in range(5):
        client.json("POST", "/api/auth/2fa/verify", {"challenge": body["challenge"], "code": "111111"})
    code, _ = client.json("POST", "/api/auth/2fa/verify",
                          {"challenge": body["challenge"], "code": get_totp(setup["secret"])})
    assert code == 400


# ── input handling ─────────────────────────────────────────────
def test_wrong_password_returns_error(client, make_user):
    u = make_user()
    code, body = client.json("POST", "/api/auth/login", {"email": u["email"], "password": "nope-nope"})
    assert code == 401 and body["error"]


def test_spoofed_forwarded_for_does_not_bypass_rate_limit(client):
    codes = [client.json("POST", "/api/auth/login", {"email": "x@y.zz", "password": "whatever1"},
                         headers={"X-Forwarded-For": f"203.0.113.{i}"})[0] for i in range(40)]
    assert 429 in codes


def test_oversized_body_rejected(server, make_user):
    import http.client
    from urllib.parse import urlparse
    u = make_user()
    url = urlparse(server)
    conn = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
    # Announce a 3 MB body; the server must refuse before reading it.
    conn.putrequest("POST", "/api/analyze")
    conn.putheader("Authorization", "Bearer " + u["token"])
    conn.putheader("Content-Type", "application/json")
    conn.putheader("Content-Length", str(3 * 1024 * 1024))
    conn.endheaders()
    assert conn.getresponse().status == 413
    conn.close()


def test_report_escapes_html(client, make_user):
    u = make_user()
    aid = _analyze(client, u, "<script>alert(1)</script> " + sample("1_clean.txt"))
    code, html, _ = client.req("GET", f"/api/report/{aid}?token={u['token']}")
    assert code == 200
    assert b"<script>alert(1)</script>" not in html
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_sse_accepts_query_token(server, client, make_user):
    u = make_user()
    _, case = client.json("POST", "/api/cases", {"name": "live"}, token=u["token"])
    r = urllib.request.urlopen(f"{server}/api/events/{case['id']}?auth={u['token']}", timeout=10)
    assert r.status == 200
    assert b"connected" in r.readline()
    r.close()


def test_page_traffic_does_not_lock_out_login(client, make_user):
    # Regression: the strict auth limiter shared the general per-IP bucket, so
    # ~20 ordinary requests blocked login and 2FA verification for a minute.
    u = make_user()
    for _ in range(30):
        client.json("GET", "/api/stats", token=u["token"])
    code, _ = client.json("POST", "/api/auth/login", {"email": u["email"], "password": u["password"]})
    assert code == 200


def test_admin_email_pins_who_can_become_admin(monkeypatch):
    from app.auth import initial_role
    monkeypatch.setenv("ATSP_ADMIN_EMAIL", "Owner@Example.com")
    assert initial_role("stranger@example.com", 0) == "analyst"  # first, but not the owner
    assert initial_role("owner@example.com", 5) == "admin"
    assert initial_role("test@atsp.ai", 0) == "analyst"


def test_first_user_is_admin_without_admin_email(monkeypatch):
    from app.auth import initial_role
    monkeypatch.delenv("ATSP_ADMIN_EMAIL", raising=False)
    assert initial_role("first@example.com", 0) == "admin"
    assert initial_role("second@example.com", 1) == "analyst"


def test_legacy_demo_account_is_locked(client, make_user):
    from app.auth import register, login, retire_demo_account
    ok, _, _ = register("test@atsp.ai", "password123", "Legacy Demo")
    assert ok
    assert login("test@atsp.ai", "password123")[0]
    assert retire_demo_account() is True
    assert not login("test@atsp.ai", "password123")[0]


def _raw_get(server, path):
    """GET without client-side path normalisation (urllib/browsers collapse '..')."""
    import http.client
    from urllib.parse import urlparse
    u = urlparse(server)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=10)
    c.request("GET", path)
    r = c.getresponse()
    out = r.status, r.read()
    c.close()
    return out


def test_icons_route_cannot_read_other_files(server):
    from app.database import DB_PATH
    db = DB_PATH.replace("\\", "/")
    for path in (f"/icons/{db}", f"/icons//{db.lstrip('/')}", "/icons/../../run.py",
                 "/icons/../index.html", "/icons//etc/passwd", r"/icons/..\..\run.py",
                 "/icons/%2e%2e/%2e%2e/run.py", "/icons/x/icons/../../run.py", "/icons/"):
        code, body = _raw_get(server, path)
        assert code == 404, path
        assert b"SQLite format" not in body and b"import" not in body
    assert _raw_get(server, "/icons/icon-192.png")[0] == 200
