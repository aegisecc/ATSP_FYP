"""
ATSP — HTTP server with all routes
"""
import json
import re
import threading
import urllib.parse
import http.server
import socketserver
import time
from pathlib import Path
from typing import Optional, Callable, Dict, Any

from app.logger_setup  import get_logger
from app.auth          import (authenticate, login, logout, register, complete_2fa_login,
                                change_password)
from app.engines       import run_analysis
from app.crypto_module import encrypt_and_embed, extract_and_decrypt, generate_aes_key, jwk_to_password
from app.database      import (save_analysis, get_analysis, list_analyses,
                                save_key, list_keys, get_key, delete_key,
                                log_crypto_op, get_logs, get_stats,
                                update_user, get_user_by_id, DB_PATH, _conn as _dc,
                                backup_db, list_backups, check_integrity,
                                export_user_data, cleanup_expired_sessions,
                                ping_db, list_users, can_view_analysis, owns_analysis)
from app.reports       import generate_html_report, save_report
from app.totp          import generate_secret, verify_totp, get_provisioning_uri, generate_qr_data_url
from app.batch         import create_batch_job, get_batch_status, list_batch_jobs
from app.ml_training   import (add_sample, get_sample_stats, start_training,
                                list_runs, get_run, ml_predict)
from app.extensions    import (
    save_alert_settings, validate_alert_settings, get_alert_settings, send_alert, test_alert_email,
    ocr_image, check_threat_intel,
    sse_subscribe, sse_unsubscribe, sse_broadcast,
    create_case, list_cases, get_case, add_analysis_to_case, post_comment,
    generate_pdf_report, compare_texts
)

# ── RATE LIMITER ──────────────────────────────────────────────
import time as _time
from collections import defaultdict

_RL: dict = defaultdict(list)
_RL_LOCK  = threading.Lock()

def _rate_limit(ip: str, max_req: int = 60, window: int = 60, bucket: str = "all") -> bool:
    """Returns True if request is ALLOWED. Blocks >max_req/window per IP per bucket."""
    now = _time.time()
    key = f"{bucket}:{ip}"
    with _RL_LOCK:
        hits = [t for t in _RL[key] if now - t < window]
        if not hits and key in _RL:
            del _RL[key]          # don't keep one entry per IP forever
        if len(hits) >= max_req:
            _RL[key] = hits
            return False
        hits.append(now)
        _RL[key] = hits
    return True

def _strict_rate_limit(ip: str) -> bool:
    """Strict 20 req/min for auth endpoints (prevent brute-force).
    Separate bucket: ordinary page traffic must not lock users out of login/2FA."""
    return _rate_limit(ip, max_req=20, window=60, bucket="auth")


import os as _os
log = get_logger("atsp.server")
STATIC_DIR  = Path(_os.environ.get("ATSP_STATIC_DIR") or (Path(__file__).parent.parent / "static"))
REPORTS_DIR = Path(_os.environ.get("ATSP_REPORTS_DIR",
              str(Path(__file__).parent.parent / "reports")))


# The page uses inline scripts and onclick handlers, so 'unsafe-inline' has to stay
# for now. The policy still blocks foreign scripts, framing, plugins, <base>
# hijacking and sending data to other sites. The CDN hosts are in connect-src
# because the service worker fetches (and caches) those files itself.
CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net/npm/chart.js@4.4.1/",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data: blob:",
    "connect-src 'self' https://cdn.jsdelivr.net/npm/chart.js@4.4.1/ https://fonts.googleapis.com https://fonts.gstatic.com",
    "object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'",
])

def _sec_headers(h):
    """Security headers; ATSPHandler.end_headers adds them to every response."""
    h.send_header("Content-Security-Policy", CSP)
    h.send_header("X-Content-Type-Options", "nosniff")
    h.send_header("X-Frame-Options", "DENY")
    h.send_header("Referrer-Policy", "no-referrer")  # report links carry a token in the URL
    h.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    h.send_header("Cross-Origin-Opener-Policy", "same-origin")
    if TRUST_PROXY and h.headers.get("X-Forwarded-Proto", "").split(",")[0].strip() == "https":
        h.send_header("Strict-Transport-Security", "max-age=31536000")
    if h.path.startswith("/api/"):
        h.send_header("Cache-Control", "no-store")

def _jresp(h, status, data):
    body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
    h.send_response(status)
    h.send_header("Content-Type", "application/json; charset=utf-8")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)

def _hresp(h, status, html):
    body = html.encode("utf-8")
    h.send_response(status)
    h.send_header("Content-Type", "text/html; charset=utf-8")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)

def _bresp(h, status, data, ct, filename="report.pdf"):
    h.send_response(status)
    h.send_header("Content-Type", ct)
    h.send_header("Content-Length", str(len(data)))
    h.send_header("Content-Disposition", f'attachment; filename="{filename}"')
    h.end_headers()
    h.wfile.write(data)

MAX_JSON_BODY  = 2 * 1024 * 1024    # 2 MB of JSON (texts, batch docs)
MAX_UPLOAD     = 10 * 1024 * 1024   # 10 MB images for OCR

def _clen(h) -> int:
    try:    return max(int(h.headers.get("Content-Length", 0)), 0)
    except (TypeError, ValueError): return -1

class BadRequest(Exception):
    """Invalid client input; the message is shown to the user."""

# Fields every handler treats as text. Checked in one place so a number, list or
# null can never reach .strip() or the database.
_TEXT_FIELDS = ("email", "password", "current", "new", "name", "code", "challenge", "text", "text_a",
                "text_b", "secret", "cover", "stego", "method", "key_id", "technique",
                "analysis_id", "message", "lang", "theme", "api_key")
_SHORT_FIELDS = {"email": 254, "password": 256, "current": 256, "new": 256, "name": 100, "code": 20,
                 "challenge": 100, "method": 40, "key_id": 100, "technique": 100,
                 "analysis_id": 100, "lang": 10, "theme": 10, "api_key": 300}

def _rbody(h):
    n = _clen(h)
    if n <= 0: return {}
    raw = h.rfile.read(n)
    try:
        d = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise BadRequest("Request body must be valid JSON.") from None
    if not isinstance(d, dict):
        raise BadRequest("Request body must be a JSON object.")
    for k in _TEXT_FIELDS:
        if k not in d: continue
        if d[k] is None: del d[k]; continue
        if not isinstance(d[k], str): raise BadRequest(f"{k} must be text.")
        if len(d[k]) > _SHORT_FIELDS.get(k, MAX_JSON_BODY): raise BadRequest(f"{k} is too long.")
        try: d[k].encode("utf-8")
        except UnicodeEncodeError: raise BadRequest(f"{k} contains invalid characters.") from None
    return d

def _rbytes(h):
    n = _clen(h)
    return h.rfile.read(n) if n > 0 else b""

def _token(h):
    a = h.headers.get("Authorization", "")
    return a[7:] if a.startswith("Bearer ") else None

def _auth(h):
    t = _token(h)
    if not t: _jresp(h, 401, {"error": "Authentication required."}); return None
    s = authenticate(t)
    if not s: _jresp(h, 401, {"error": "Session expired or invalid."}); return None
    return s

TRUST_PROXY = _os.environ.get("ATSP_TRUST_PROXY", "").lower() in ("1", "true", "yes")

def _ip(h):
    """Client IP for rate limiting / audit logs.

    X-Forwarded-For is client-controlled, so trusting it unconditionally lets
    anyone dodge the login rate limit by sending a random value per request.
    Only honour it behind a reverse proxy (ATSP_TRUST_PROXY=1), and then take
    the right-most entry: the one appended by our own proxy.
    """
    if TRUST_PROXY:
        xff = h.headers.get("X-Forwarded-For", "")
        if xff.strip():
            return xff.split(",")[-1].strip()
    return h.client_address[0]
def _qs(h): return urllib.parse.parse_qs(urllib.parse.urlparse(h.path).query)


_ICON_NAME = re.compile(r"[A-Za-z0-9_-]+\.(?:png|svg)")


class ATSPHandler(http.server.BaseHTTPRequestHandler):

    timeout = 60  # seconds a client may stall a read or write before it is dropped

    def log_message(self, fmt, *args):
        # Without the query string: report and event links carry the session token there.
        log.debug("HTTP %s %s", self.command, getattr(self, "path", "").split("?")[0])

    def version_string(self): return "ATSP"

    def end_headers(self):
        if getattr(self, "path", None) is not None and getattr(self, "headers", None) is not None:
            _sec_headers(self)
        super().end_headers()

    # No CORS headers anywhere: the UI is served from this same origin, so other
    # websites have no reason to read the API.
    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, POST, DELETE")
        self.end_headers()

    def do_GET(self):    self._guarded(self._get)
    def do_POST(self):   self._guarded(self._post)
    def do_DELETE(self): self._guarded(self._delete)

    def _guarded(self, fn):
        """One place that turns errors into responses without leaking internals."""
        try:
            fn()
        except BadRequest as e:
            _jresp(self, 400, {"error": str(e)})
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
            self.close_connection = True
        except Exception:
            log.error("Unhandled error on %s %s", self.command, self.path.split("?")[0], exc_info=True)
            self.close_connection = True
            _jresp(self, 500, {"error": "Internal error."})

    def _get(self):
        p  = self.path.split("?")[0].rstrip("/") or "/"
        ip = _ip(self)
        if not _rate_limit(ip, max_req=200, window=60):
            _jresp(self, 429, {"error": "Rate limit exceeded. Max 200 requests/minute."}); return
        if p in ("/", "/index.html"):
            self._static(STATIC_DIR/"index.html","text/html"); return
        if p == "/manifest.json":
            self._static(STATIC_DIR/"manifest.json","application/manifest+json"); return
        if p == "/sw.js":
            self._static_sw(STATIC_DIR/"sw.js"); return
        if p == "/favicon.ico":
            self._static(STATIC_DIR/"favicon.ico","image/x-icon"); return
        if p.startswith("/icons/"):
            fname = p[len("/icons/"):]
            # Plain file names only: "..", "/" or "C:" would escape the icons
            # folder and expose any file on the server, including the database.
            if not _ICON_NAME.fullmatch(fname):
                log.warning("Blocked path traversal attempt: %r", p[:200], extra={"ip": ip})
                _jresp(self, 404, {"error": "File not found."}); return
            ct = "image/svg+xml" if fname.endswith(".svg") else "image/png"
            self._static(STATIC_DIR/"icons"/fname, ct); return
        if p.startswith("/api/report/") and p.endswith("/pdf"):
            self._report_pdf(p.split("/api/report/")[1][:-4], ip); return
        if p.startswith("/api/report/"):
            self._report_html(p.split("/api/report/")[-1], ip); return
        if p.startswith("/api/analysis/"):
            self._get_analysis(p.split("/api/analysis/")[-1], ip); return
        if p.startswith("/api/batch/"):
            self._batch_status(p.split("/api/batch/")[-1], ip); return
        if p.startswith("/api/ml/run/"):
            self._ml_run_detail(p.split("/api/ml/run/")[-1], ip); return
        if p.startswith("/api/case/"):
            self._get_case(p.split("/api/case/")[-1], ip); return
        if p.startswith("/api/events/"):
            self._sse(p.split("/api/events/")[-1], ip); return
        ROUTES = {
            "/api/history": self._get_history, "/api/keys": self._get_keys,
            "/api/stats": self._get_stats,     "/api/logs": self._get_logs,
            "/api/timeline": self._get_timeline,
            "/api/batch": self._list_batch,
            "/api/ml/stats": self._ml_stats,   "/api/ml/runs": self._ml_runs,
            "/api/cases": self._list_cases,
            "/api/alerts/settings": self._get_alert_settings,
            "/api/db/health":    self._db_health,
            "/api/db/backups":   self._db_backups,
            "/api/db/export":    self._db_export,
            "/health":           self._health_check,
            "/api/admin/users":  self._admin_users,
            "/api/admin/stats":  self._admin_global_stats,
        }
        fn = ROUTES.get(p)
        if fn: fn(ip)
        else:  _jresp(self, 404, {"error": "Not found."})

    def _post(self):
        p  = self.path.rstrip("/")
        ip = _ip(self)
        n = _clen(self)
        if n < 0:
            self.close_connection = True
            _jresp(self, 400, {"error": "Invalid Content-Length."}); return
        if n > (MAX_UPLOAD if p == "/api/ocr" else MAX_JSON_BODY):
            # Refuse without reading the body, then drop the connection.
            self.close_connection = True
            _jresp(self, 413, {"error": "Request body too large."}); return
        if not _rate_limit(ip, max_req=100, window=60):
            self._discard_body(n)
            _jresp(self, 429, {"error": "Rate limit exceeded. Max 100 requests/minute."}); return
        if p.startswith("/api/case/") and p.endswith("/comment"):
            self._post_comment(p.split("/api/case/")[1][:-8], ip); return
        if p.startswith("/api/case/") and p.endswith("/analysis"):
            self._add_to_case(p.split("/api/case/")[1][:-9], ip); return
        ROUTES = {
            "/api/auth/login":       self._login,
            "/api/auth/register":    self._register,
            "/api/auth/logout":      self._logout_route,
            "/api/auth/password":    self._change_password,
            "/api/db/backup":        self._db_backup,
            "/api/auth/2fa/setup":   self._2fa_setup,
            "/api/auth/2fa/verify":  self._2fa_verify,
            "/api/auth/2fa/disable": self._2fa_disable,
            "/api/analyze":          self._analyze,
            "/api/compare":          self._compare,
            "/api/ocr":              self._ocr,
            "/api/encrypt":          self._encrypt,
            "/api/decrypt":          self._decrypt,
            "/api/keys/generate":    self._gen_key,
            "/api/batch/submit":     self._batch_submit,
            "/api/ml/sample":        self._ml_add_sample,
            "/api/ml/train":         self._ml_train,
            "/api/ml/predict":       self._ml_predict,
            "/api/cases":            self._create_case,
            "/api/alerts/settings":  self._save_alert_settings,
            "/api/alerts/test":      self._test_alert,
            "/api/settings":         self._save_settings,
        }
        fn = ROUTES.get(p)
        if fn: fn(ip)
        else:  _jresp(self, 404, {"error": "Endpoint not found."})

    def _delete(self):
        ip = _ip(self)
        if not _rate_limit(ip, max_req=100, window=60):
            _jresp(self, 429, {"error": "Rate limit exceeded. Max 100 requests/minute."}); return
        p = self.path.rstrip("/")
        if p.startswith("/api/keys/"):
            s = _auth(self)
            if not s: return
            kid = p.split("/api/keys/")[-1]
            delete_key(kid, s["user_id"])
            _jresp(self, 200, {"message": "Key deleted."})
        else:
            _jresp(self, 404, {"error": "Not found."})

    def _discard_body(self, n=None):
        """Consume an unread (size-checked) request body before an early reply,
        otherwise some clients see a reset instead of the error response."""
        n = _clen(self) if n is None else n
        if n > 0: self.rfile.read(n)

    # ── STATIC ──────────────────────────────────────────────
    def _static(self, fpath, ct):
        if not Path(fpath).exists():
            _jresp(self, 404, {"error": "File not found."}); return
        body = Path(fpath).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ct+"; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=86400")
        self.end_headers(); self.wfile.write(body)

    def _static_sw(self, fpath):
        """Service worker must never be cached by browser."""
        if not Path(fpath).exists():
            _jresp(self, 404, {"error": "sw.js not found."}); return
        body = Path(fpath).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/javascript")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Service-Worker-Allowed", "/")
        self.end_headers(); self.wfile.write(body)

    # ── AUTH ────────────────────────────────────────────────
    def _login(self, ip):
        if not _strict_rate_limit(ip):
            self._discard_body(); _jresp(self, 429, {"error": "Too many login attempts. Wait 60 seconds."}); return
        b = _rbody(self)
        ok, msg, user = login(b.get("email",""), b.get("password",""), ip)
        if ok:
            if user.get("requires_2fa"):
                _jresp(self, 200, {"requires_2fa": True, "challenge": user["challenge"]})
            else:
                _jresp(self, 200, {"user": user, "message": msg})
        else:
            _jresp(self, 401, {"error": msg})

    def _register(self, ip):
        if not _strict_rate_limit(ip):
            self._discard_body(); _jresp(self, 429, {"error": "Too many requests. Wait 60 seconds."}); return
        b = _rbody(self)
        ok, msg, user = register(b.get("email",""), b.get("password",""), b.get("name",""), ip)
        if ok: _jresp(self, 201, {"user": user, "message": msg})
        else:  _jresp(self, 400, {"error": msg})

    def _logout_route(self, ip):
        t = _token(self)
        if t: logout(t, ip)
        _jresp(self, 200, {"message": "Logged out."})

    def _change_password(self, ip):
        if not _strict_rate_limit(ip):
            self._discard_body(); _jresp(self, 429, {"error": "Too many attempts. Wait 60 seconds."}); return
        s = _auth(self)
        if not s: return
        b = _rbody(self)
        ok, msg = change_password(s["user_id"], b.get("current",""), b.get("new",""), _token(self), ip)
        _jresp(self, 200 if ok else 400, {"message": msg} if ok else {"error": msg})

    def _2fa_setup(self, ip):
        s = _auth(self)
        if not s: return
        if s.get("totp_enabled"):
            _jresp(self, 409, {"error": "2FA is already enabled. Disable it first."}); return
        secret = generate_secret()
        uri    = get_provisioning_uri(secret, s["email"])
        qr     = generate_qr_data_url(uri)
        update_user(s["user_id"], totp_secret=secret, totp_enabled=0)
        log.info("2FA setup: %s", s["email"], extra={"user_id": s["user_id"]})
        _jresp(self, 200, {"secret": secret, "uri": uri, "qr_data_url": qr})

    def _2fa_verify(self, ip):
        """Two uses:
        * {challenge, code}  — second login step; returns the session.
        * {code} + Bearer    — confirm a freshly set-up secret and enable 2FA.
        """
        if not _strict_rate_limit(ip):
            self._discard_body(); _jresp(self, 429, {"error": "Too many attempts. Wait 60 seconds."}); return
        b    = _rbody(self)
        code = str(b.get("code", ""))
        if b.get("challenge"):
            ok, msg, user = complete_2fa_login(b["challenge"], code, ip)
            if ok: _jresp(self, 200, {"user": user, "message": msg})
            else:  _jresp(self, 400, {"error": msg})
            return
        s = _auth(self)
        if not s: return
        user = get_user_by_id(s["user_id"])
        if not user or not user.get("totp_secret"):
            _jresp(self, 400, {"error": "2FA not configured. Run setup first."}); return
        if not verify_totp(user["totp_secret"], code):
            # 400 rather than 401: the session is fine, the code is not.
            _jresp(self, 400, {"error": "Invalid 2FA code. Try again."}); return
        update_user(s["user_id"], totp_enabled=1)
        log.info("2FA enabled: %s", s["email"], extra={"user_id": s["user_id"]})
        _jresp(self, 200, {"message": "2FA enabled."})

    def _2fa_disable(self, ip):
        if not _strict_rate_limit(ip):
            self._discard_body(); _jresp(self, 429, {"error": "Too many attempts. Wait 60 seconds."}); return
        s = _auth(self)
        if not s: return
        b = _rbody(self)
        u = get_user_by_id(s["user_id"])
        if not verify_totp(u.get("totp_secret") or "", str(b.get("code",""))):
            log.warning("2FA disable rejected", extra={"ip": ip, "user_id": s["user_id"]})
            _jresp(self, 400, {"error": "Invalid code."}); return
        log.warning("2FA disabled", extra={"ip": ip, "user_id": s["user_id"]})
        update_user(s["user_id"], totp_enabled=0, totp_secret=None)
        _jresp(self, 200, {"message": "2FA disabled."})

    # ── CORE ANALYSIS ───────────────────────────────────────
    def _analyze(self, ip):
        s = _auth(self)
        if not s: return
        b = _rbody(self)
        text = b.get("text","").strip()
        if not text: _jresp(self, 400, {"error": "text is required."}); return
        t0 = time.time()
        arabic_chars = sum(1 for c in text if '\u0600' <= c <= '\u06ff')
        log.info("Analysis request — total=%d chars, arabic=%d chars, utf8_bytes=%d",
                 len(text), arabic_chars, len(text.encode('utf-8')),
                 extra={"user_id": s["user_id"], "ip": ip, "text_length": len(text)})
        try:
            result = run_analysis(text)
            ml = ml_predict(text)
            if ml: result["ml_prediction"] = ml
            result["threat_intel"] = check_threat_intel(result)
            aid = save_analysis(s["user_id"], text, result)
            result["analysis_id"] = aid
            dur = round((time.time()-t0)*1000, 1)
            # Detailed per-engine log
            for t in result.get("techniques", []):
                if t.get("score", 0) > 0.05:
                    log.info("  ENGINE %-22s score=%.3f count=%-4d %s",
                             t.get("label","?"), t.get("score",0), t.get("count",0), t.get("detail",""),
                             extra={"user_id": s["user_id"], "engine": t.get("id")})
            if result.get("payloads"):
                for p in result["payloads"]:
                    log.warning("  PAYLOAD DECODED via %-20s conf=%.0f%%  decoded=%r",
                                p.get("method","?"), p.get("confidence",0)*100,
                                p.get("decoded","")[:60],
                                extra={"user_id": s["user_id"]})
            if result.get("threat_intel"):
                for ti in result["threat_intel"]:
                    log.warning("  THREAT INTEL MATCH: %s [%s] — %s",
                                ti.get("name","?"), ti.get("severity","?"),
                                "; ".join(ti.get("match_reasons",[])),
                                extra={"user_id": s["user_id"]})
            log.info("Analysis COMPLETE — id=%s score=%.4f verdict=%-8s anomalies=%-4d payloads=%d dur=%sms",
                     aid[:8], result["score"], result["verdict"],
                     len(result.get("all_anomalies",[])), len(result.get("payloads",[])), dur,
                     extra={"user_id": s["user_id"], "analysis_id": aid,
                            "score": result["score"], "verdict": result["verdict"],
                            "duration_ms": dur})
            # AI commentary — Anthropic if key available, else local engine
            api_key = s.get("api_key") or ""
            if api_key and api_key.startswith("sk-ant"):
                import threading as _t
                def _ai_background(aid_=aid, tech_=result.get("techniques",[]), txt_=text, key_=api_key, uid_=s["user_id"]):
                    try:
                        from app.extensions import _run_anthropic_ai
                        ai = _run_anthropic_ai(txt_, tech_, key_)
                        if ai:
                            from app.database import _conn as _dc, _lock as _lk
                            import json as _j
                            with _lk:
                                conn = _dc()
                                conn.execute("UPDATE analyses SET ai_commentary=? WHERE id=?",
                                             (_j.dumps(ai), aid_))
                                conn.commit(); conn.close()
                            log.info("Anthropic AI commentary saved for %s", aid_[:8], extra={"user_id": uid_})
                    except Exception as _e:
                        log.warning("Anthropic AI failed, using local: %s", _e, extra={"user_id": uid_})
                _t.Thread(target=_ai_background, daemon=True).start()
                result["ai"] = {"source": "anthropic_pending"}
            else:
                from app.engines import local_forensic_analysis
                result["ai"] = local_forensic_analysis(result)
                # Save local AI to DB too
                import json as _j
                from app.database import _conn as _dc, _lock as _lk
                with _lk:
                    conn = _dc(); conn.execute("UPDATE analyses SET ai_commentary=? WHERE id=?",(_j.dumps(result["ai"]), aid)); conn.commit(); conn.close()
                log.info("Local forensic AI applied for %s", aid[:8], extra={"user_id": s["user_id"]})
            send_alert(s["user_id"], result, aid)
            _jresp(self, 200, result)
        except Exception as e:
            log.error("Analysis FAILED — %s", e, exc_info=True, extra={"user_id": s["user_id"]})
            _jresp(self, 500, {"error": "Analysis failed."})

    def _compare(self, ip):
        s = _auth(self)
        if not s: return
        b = _rbody(self)
        ta, tb = b.get("text_a","").strip(), b.get("text_b","").strip()
        if not ta or not tb: _jresp(self, 400, {"error": "text_a and text_b required."}); return
        _jresp(self, 200, compare_texts(ta, tb))

    def _ocr(self, ip):
        s = _auth(self)
        if not s: return
        img = _rbytes(self)
        if not img: _jresp(self, 400, {"error": "Image data required."}); return
        ok, text = ocr_image(img)
        if ok: _jresp(self, 200, {"text": text, "char_count": len(text)})
        else:  _jresp(self, 400, {"error": text})

    # ── CRYPTO ──────────────────────────────────────────────
    def _encrypt(self, ip):
        s = _auth(self)
        if not s: return
        b = _rbody(self); pw = b.get("password","")
        if b.get("key_id"):
            k = get_key(b["key_id"], s["user_id"])
            if not k: _jresp(self, 404, {"error":"Key not found."}); return
            pw = jwk_to_password(json.loads(k["jwk_json"]))
        try:
            method_used = b.get("method","zwj")
            stego, n, method_used = encrypt_and_embed(b.get("secret",""), b.get("cover",""), pw, method=method_used)
            log_crypto_op(s["user_id"],"encrypt","AES-256-GCM",b.get("key_id"),True)
            log.info("ENCRYPT OK — method=%s hidden=%d bytes original=%d stego=%d",
                     method_used, n, len(b.get("cover","")), len(stego),
                     extra={"user_id": s["user_id"], "method": method_used})
            _jresp(self, 200, {"stego_text":stego,"hidden_bytes":n,"original_length":len(b.get("cover","")),"stego_length":len(stego),"method":method_used})
        except ValueError as e:
            log_crypto_op(s["user_id"],"encrypt","AES-256-GCM",b.get("key_id"),False,str(e))
            _jresp(self, 400, {"error": str(e)})

    def _decrypt(self, ip):
        s = _auth(self)
        if not s: return
        b = _rbody(self); pw = b.get("password","")
        if b.get("key_id"):
            k = get_key(b["key_id"], s["user_id"])
            if not k: _jresp(self, 404, {"error":"Key not found."}); return
            pw = jwk_to_password(json.loads(k["jwk_json"]))
        try:
            pt, dec_method = extract_and_decrypt(b.get("stego",""), pw)
            log_crypto_op(s["user_id"],"decrypt","AES-256-GCM",b.get("key_id"),True)
            log.info("DECRYPT OK — method=%s plaintext_len=%d",
                     dec_method, len(pt), extra={"user_id": s["user_id"], "method": dec_method})
            _jresp(self, 200, {"plaintext": pt, "method_detected": dec_method})
        except ValueError as e:
            log_crypto_op(s["user_id"],"decrypt","AES-256-GCM",b.get("key_id"),False,str(e))
            _jresp(self, 400, {"error": str(e)})

    def _gen_key(self, ip):
        s = _auth(self)
        if not s: return
        b = _rbody(self); jwk = generate_aes_key()
        kid = save_key(s["user_id"], b.get("name","Unnamed Key"), json.dumps(jwk))
        log.info("Key generated: %s", kid[:8], extra={"user_id": s["user_id"]})
        _jresp(self, 201, {"id":kid,"name":b.get("name","Unnamed Key"),"algorithm":"AES-256-GCM","jwk":jwk})

    # ── REPORTS ─────────────────────────────────────────────
    def _auth_qs(self, *names):
        """Auth from header, or from a query param for <a>/EventSource links."""
        qs = _qs(self)
        for n in names:
            qtok = qs.get(n, [None])[0]
            if qtok:
                s = authenticate(qtok)
                if not s: _jresp(self, 401, {"error": "Invalid token."})
                return s
        return _auth(self)

    def _visible_analysis(self, aid, s):
        """Fetch an analysis the session may see; 404 (not 403) otherwise,
        so analysis IDs of other users cannot be probed."""
        a = get_analysis(aid) if can_view_analysis(aid, s) else None
        if not a: _jresp(self, 404, {"error": "Not found."})
        return a

    def _report_html(self, aid, ip):
        s = self._auth_qs("token")
        if not s: return
        a = self._visible_analysis(aid, s)
        if not a: return
        html = generate_html_report(a, s.get("name","Analyst"))
        save_report(a, s.get("name","Analyst"))
        _hresp(self, 200, html)

    def _report_pdf(self, aid, ip):
        s = self._auth_qs("token")
        if not s: return
        a = self._visible_analysis(aid, s)
        if not a: return
        try:
            pdf = generate_pdf_report(a, s.get("name","Analyst"))
            _bresp(self, 200, pdf, "application/pdf", f"atsp_report_{aid[:8]}.pdf")
            log.info("PDF report: %s", aid[:8], extra={"user_id": s["user_id"]})
        except Exception as e:
            log.error("PDF failed: %s", e, exc_info=True, extra={"user_id": s["user_id"]})
            _jresp(self, 500, {"error": "PDF report could not be created."})

    # ── HISTORY / STATS ─────────────────────────────────────
    def _get_history(self, ip):
        s = _auth(self)
        if not s: return
        _jresp(self, 200, {"items": list_analyses(s["user_id"])})

    def _get_analysis(self, aid, ip):
        s = _auth(self)
        if not s: return
        a = self._visible_analysis(aid, s)
        if a: _jresp(self, 200, a)

    def _get_stats(self, ip):
        s = _auth(self)
        if not s: return
        _jresp(self, 200, get_stats(s["user_id"]))

    def _get_timeline(self, ip):
        s = _auth(self)
        if not s: return
        conn = _dc()
        rows = conn.execute("""
            SELECT date(created_at) as day, COUNT(*) as total,
                   SUM(CASE WHEN verdict IN ('HIGH','CRITICAL') THEN 1 ELSE 0 END) as threats,
                   ROUND(AVG(final_score),4) as avg_score
            FROM analyses WHERE user_id=? AND created_at >= date('now','-29 days')
            GROUP BY day ORDER BY day
        """, (s["user_id"],)).fetchall()
        conn.close()
        _jresp(self, 200, {"timeline": [dict(r) for r in rows]})

    def _get_logs(self, ip):
        s = _auth(self)
        if not s: return
        qs = _qs(self)
        try:    limit = min(max(int(qs.get("limit", ["300"])[0]), 1), 1000)
        except ValueError: limit = 300
        # System logs contain other users' emails, IPs and decoded payloads:
        # analysts only see their own entries; admins see everything.
        uid = None if s.get("role") == "admin" else s["user_id"]
        _jresp(self, 200, {"logs": get_logs(limit=limit, level=qs.get("level",[None])[0], user_id=uid)})

    def _get_keys(self, ip):
        s = _auth(self)
        if not s: return
        _jresp(self, 200, {"keys": list_keys(s["user_id"])})

    # ── BATCH ───────────────────────────────────────────────
    def _batch_submit(self, ip):
        s = _auth(self)
        if not s: return
        b = _rbody(self); docs = b.get("documents",[])
        if not isinstance(docs, list): raise BadRequest("documents must be a list.")
        if not docs: _jresp(self, 400, {"error":"documents list required."}); return
        jid = create_batch_job(s["user_id"], b.get("name",""), [str(d) for d in docs])
        _jresp(self, 202, {"job_id":jid,"queued":len(docs),"message":f"Batch queued ({len(docs)} docs)."})

    def _batch_status(self, jid, ip):
        s = _auth(self)
        if not s: return
        r = get_batch_status(jid, s["user_id"])
        if not r: _jresp(self, 404, {"error":"Job not found."}); return
        _jresp(self, 200, r)

    def _list_batch(self, ip):
        s = _auth(self)
        if not s: return
        _jresp(self, 200, {"jobs": list_batch_jobs(s["user_id"])})

    # ── ML ──────────────────────────────────────────────────
    def _ml_add_sample(self, ip):
        s = _auth(self)
        if not s: return
        b = _rbody(self)
        if not b.get("text","").strip(): raise BadRequest("text is required.")
        if b.get("label", 0) not in (0, 1): raise BadRequest("label must be 0 or 1.")
        sid = add_sample(s["user_id"], b["text"], int(b.get("label",0)), b.get("technique"))
        _jresp(self, 201, {"id":sid,"message":"Sample added."})

    def _ml_train(self, ip):
        s = _auth(self)
        if not s: return
        ok, msg, rid = start_training(s["user_id"])
        if ok: _jresp(self, 202, {"run_id":rid,"message":msg})
        else:  _jresp(self, 400, {"error":msg})

    def _ml_stats(self, ip):
        s = _auth(self)
        if not s: return
        _jresp(self, 200, get_sample_stats())

    def _ml_runs(self, ip):
        s = _auth(self)
        if not s: return
        _jresp(self, 200, {"runs": list_runs()})

    def _ml_run_detail(self, rid, ip):
        s = _auth(self)
        if not s: return
        r = get_run(rid)
        if not r: _jresp(self, 404, {"error":"Run not found."}); return
        _jresp(self, 200, r)

    def _ml_predict(self, ip):
        s = _auth(self)
        if not s: return
        b = _rbody(self); r = ml_predict(b.get("text",""))
        if r: _jresp(self, 200, r)
        else: _jresp(self, 503, {"error":"No trained model available."})

    # ── COLLABORATION ───────────────────────────────────────
    def _create_case(self, ip):
        s = _auth(self)
        if not s: return
        b = _rbody(self)
        cid = create_case(s["user_id"], b.get("name","Untitled Case"))
        _jresp(self, 201, {"id":cid,"message":"Case created."})

    def _list_cases(self, ip):
        s = _auth(self)
        if not s: return
        _jresp(self, 200, {"cases": list_cases(s["user_id"])})

    def _get_case(self, cid, ip):
        s = _auth(self)
        if not s: return
        c = get_case(cid)
        if not c: _jresp(self, 404, {"error":"Case not found."}); return
        _jresp(self, 200, c)

    def _add_to_case(self, cid, ip):
        s = _auth(self)
        if not s: return
        b = _rbody(self)
        aid = b.get("analysis_id", "")
        if not get_case(cid): _jresp(self, 404, {"error": "Case not found."}); return
        # Sharing an analysis into a case exposes it to every analyst, so only
        # its owner (or an admin) may do that.
        if not (s.get("role") == "admin" or owns_analysis(aid, s["user_id"])):
            _jresp(self, 404, {"error": "Analysis not found."}); return
        add_analysis_to_case(cid, aid, s["user_id"])
        _jresp(self, 200, {"message":"Analysis added to case."})

    def _post_comment(self, cid, ip):
        s = _auth(self)
        if not s: return
        b = _rbody(self)
        msg = str(b.get("message", "")).strip()[:4000]
        if not msg: _jresp(self, 400, {"error": "message is required."}); return
        if not get_case(cid): _jresp(self, 404, {"error": "Case not found."}); return
        c = post_comment(cid, s["user_id"], s.get("name","Analyst"), msg)
        _jresp(self, 201, c)

    def _sse(self, case_id, ip):
        # EventSource cannot set headers, so the UI passes the token as ?auth=
        s = self._auth_qs("auth", "token")
        if not s: return
        if not get_case(case_id): _jresp(self, 404, {"error": "Case not found."}); return
        self.send_response(200)
        for k,v in [("Content-Type","text/event-stream"),("Cache-Control","no-cache"),("Connection","keep-alive")]:
            self.send_header(k, v)
        self.end_headers()
        q = sse_subscribe(case_id)
        try:
            self.wfile.write(b'data: {"connected":true}\n\n')
            self.wfile.flush()
            while True:
                import queue as _q
                try:
                    msg = q.get(timeout=25)
                    self.wfile.write(msg.encode("utf-8"))
                    self.wfile.flush()
                except _q.Empty:
                    self.wfile.write(b": heartbeat\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            sse_unsubscribe(case_id, q)

    # ── ALERTS ──────────────────────────────────────────────
    def _save_alert_settings(self, ip):
        s = _auth(self)
        if not s: return
        try: cfg = validate_alert_settings(_rbody(self))
        except ValueError as e: raise BadRequest(str(e)) from None
        save_alert_settings(s["user_id"], cfg)
        _jresp(self, 200, {"message":"Alert settings saved."})

    def _get_alert_settings(self, ip):
        s = _auth(self)
        if not s: return
        _jresp(self, 200, get_alert_settings(s["user_id"]))

    def _test_alert(self, ip):
        s = _auth(self)
        if not s: return
        if not _rate_limit(s["user_id"], max_req=5, window=300, bucket="mailtest"):
            _jresp(self, 429, {"error": "Too many test emails. Wait 5 minutes."}); return
        ok, msg = test_alert_email(s["user_id"])
        if ok: _jresp(self, 200, {"message":msg})
        else:  _jresp(self, 400, {"error":msg})

    def _save_settings(self, ip):
        s = _auth(self)
        if not s: return
        b = _rbody(self)
        upd = {k:b[k] for k in ("name","lang","theme","api_key") if k in b}
        if "name" in upd:
            upd["name"] = upd["name"].strip()
            if not 2 <= len(upd["name"]) <= 32: raise BadRequest("Display name must be 2 to 32 characters.")
        if upd.get("lang", "en") not in ("en", "ar"): raise BadRequest("Unknown language.")
        if upd.get("theme", "dark") not in ("dark", "light"): raise BadRequest("Unknown theme.")
        if upd:
            try:
                update_user(s["user_id"], **upd)
            except ValueError as e:
                _jresp(self, 409, {"error": str(e)}); return
        log.info("Settings updated — user %s", s["user_id"], extra={"user_id":s["user_id"]})
        _jresp(self, 200, {"message":"Settings saved."})


    # ── HEALTH CHECK ─────────────────────────────────────────
    def _health_check(self, ip):
        """Public health endpoint for load balancers / uptime monitors."""
        ok = ping_db()
        _jresp(self, 200 if ok else 503, {
            "status": "ok" if ok else "degraded",
            "db": "ok" if ok else "unavailable",
            "version": "3.1",
            "uptime": "running"
        })

    # ── ADMIN ─────────────────────────────────────────────────
    def _admin_users(self, ip):
        s = _auth(self)
        if not s: return
        if s.get("role") != "admin":
            _jresp(self, 403, {"error": "Admin access required."}); return
        from app.database import list_users
        _jresp(self, 200, {"users": list_users()})

    def _admin_global_stats(self, ip):
        s = _auth(self)
        if not s: return
        if s.get("role") != "admin":
            _jresp(self, 403, {"error": "Admin access required."}); return
        conn = _dc()
        stats = {
            "total_users":    conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "total_analyses": conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0],
            "total_encrypts": conn.execute("SELECT COUNT(*) FROM crypto_ops WHERE operation='encrypt'").fetchone()[0],
            "total_keys":     conn.execute("SELECT COUNT(*) FROM encryption_keys").fetchone()[0],
            "recent_users":   [dict(r) for r in conn.execute(
                "SELECT email,name,role,created_at,last_login FROM users ORDER BY created_at DESC LIMIT 20"
            ).fetchall()],
            "verdicts": [dict(r) for r in conn.execute(
                "SELECT verdict, COUNT(*) as cnt FROM analyses GROUP BY verdict"
            ).fetchall()],
        }
        conn.close()
        _jresp(self, 200, stats)

    # ── DATABASE / PERSISTENCE ──────────────────────────────
    def _db_health(self, ip):
        s = _auth(self)
        if not s: return
        h = check_integrity()
        if s.get("role") == "admin":
            h["backups_list"] = list_backups()[:5]
            h["data_location"] = str(Path(DB_PATH).parent)
        else:
            h.pop("db_path", None)
        _jresp(self, 200, h)

    def _require_admin(self):
        s = _auth(self)
        if s and s.get("role") != "admin":
            _jresp(self, 403, {"error": "Admin access required."}); return None
        return s

    def _db_backups(self, ip):
        s = self._require_admin()
        if not s: return
        _jresp(self, 200, {"backups": list_backups()})

    def _db_backup(self, ip):
        s = self._require_admin()
        if not s: return
        bk = backup_db()
        if bk:
            log.info("Manual backup created: %s", bk.name, extra={"user_id": s["user_id"]})
            _jresp(self, 200, {"message": f"Backup created: {bk.name}", "name": bk.name})
        else:
            _jresp(self, 500, {"error": "Backup failed."})

    def _db_export(self, ip):
        s = _auth(self)
        if not s: return
        data = export_user_data(s["user_id"])
        import json as _j
        body = _j.dumps(data, ensure_ascii=False, indent=2, default=str).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Disposition", 'attachment; filename="atsp_export.json"')
        self.end_headers()
        self.wfile.write(body)
        log.info("Data exported by %s", s.get("email","?"), extra={"user_id": s["user_id"]})


class ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

_srv = None

def start_server(host="127.0.0.1", port=7890):
    global _srv
    s = ThreadedServer((host, port), ATSPHandler)
    _srv = s
    threading.Thread(target=s.serve_forever, daemon=True).start()
    log.info("ATSP server at http://%s:%d", host, port)
    return s

def stop_server():
    if _srv: _srv.shutdown()
