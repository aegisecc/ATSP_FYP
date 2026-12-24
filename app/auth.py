"""
ATSP — Authentication: PBKDF2-SHA256 password hashing + session tokens
"""
import os
import hashlib
import hmac
import secrets
import re
import threading
import time
from typing import Optional, Tuple
from app.database import (
    create_user, get_user_by_email, create_session,
    get_session, delete_session, get_user_by_id, update_user, delete_user_sessions
)
from app.logger_setup import get_logger

log = get_logger("atsp.auth")

PBKDF2_ITERS  = 480_000
PBKDF2_DK_LEN = 32


def hash_password(password: str) -> str:
    """Return PBKDF2-HMAC-SHA256 hash as hex:salt string."""
    salt = secrets.token_bytes(16)
    dk   = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERS, PBKDF2_DK_LEN)
    return dk.hex() + ":" + salt.hex()


def verify_password(password: str, stored: str) -> bool:
    """Constant-time comparison."""
    try:
        dk_hex, salt_hex = stored.split(":")
        salt = bytes.fromhex(salt_hex)
        dk   = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERS, PBKDF2_DK_LEN)
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


def validate_email(email: str) -> bool:
    return bool(re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", email))


def register(email: str, password: str, name: str, ip: str = None) -> Tuple[bool, str, Optional[dict]]:
    """
    Returns (success, message, user_dict).
    Enforces: unique email (case-insensitive), unique name (case-insensitive),
    password >= 8 chars.
    """
    email = email.strip().lower()
    name  = name.strip()

    if not validate_email(email):
        return False, "Invalid email address.", None
    if len(password) < 8:
        return False, "Password must be at least 8 characters.", None
    if len(name) < 2:
        return False, "Display name must be at least 2 characters.", None
    if len(name) > 32:
        return False, "Display name must be 32 characters or fewer.", None

    # Pre-check for clearer error messages
    if get_user_by_email(email):
        log.warning("Register blocked — email taken: %s", email, extra={"ip": ip})
        return False, "That email address is already registered. Please sign in instead.", None

    # Check name uniqueness directly (COLLATE NOCASE in DB)
    from app.database import _conn as _dbc
    _c = _dbc()
    _name_taken = _c.execute("SELECT id FROM users WHERE name=? COLLATE NOCASE",(name,)).fetchone()
    _c.close()
    if _name_taken:
        log.warning("Register blocked — name taken: %s", name, extra={"ip": ip})
        return False, f"The display name '{name}' is already taken. Please choose a different name.", None

    try:
        pw_hash = hash_password(password)
        from app.database import _conn as _dbc2
        _cx = _dbc2()
        non_demo = _cx.execute(
            "SELECT COUNT(*) FROM users WHERE email != 'test@atsp.ai' COLLATE NOCASE"
        ).fetchone()[0]
        _cx.close()
        role = initial_role(email, non_demo)
        user  = create_user(email, pw_hash, name, role=role)
        token = create_session(user["id"], ip)
        if role == "admin":
            log.info("ADMIN created: %s name='%s' id=%s", email, name, user["id"], extra={"ip": ip})
        else:
            log.info("New user: %s name='%s' id=%s", email, name, user["id"], extra={"ip": ip})
        return True, "Account created successfully.", {**user, "user_id": user["id"], "token": token}
    except ValueError as e:
        log.warning("Register conflict: %s", e, extra={"ip": ip})
        return False, str(e), None
    except Exception as e:
        log.error("Register error for %s: %s", email, e, extra={"ip": ip})
        return False, "Registration failed. Please try again.", None


LEGACY_DEMO_EMAIL = "test@atsp.ai"


def retire_demo_account() -> bool:
    """Lock the demo login that older versions created with a published password.

    The row is kept (analyses and cases may reference it), but its password is
    replaced with an unguessable one, it is demoted, and its sessions are ended.
    Returns True if an account was locked.
    """
    from app.database import _conn as _dbc3
    c = _dbc3()
    try:
        row = c.execute("SELECT id FROM users WHERE email=? COLLATE NOCASE",
                        (LEGACY_DEMO_EMAIL,)).fetchone()
        if not row:
            return False
        uid = row[0]
        c.execute("UPDATE users SET pw_hash=?, role='analyst', api_key=NULL WHERE id=?",
                  (hash_password(secrets.token_urlsafe(32)), uid))
        c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        c.commit()
        log.warning("Locked legacy demo account %s", LEGACY_DEMO_EMAIL)
        return True
    finally:
        c.close()


def initial_role(email: str, existing_non_demo_users: int) -> str:
    """Role for a newly registered account.

    If ATSP_ADMIN_EMAIL is set, only that address can ever become admin, so a
    stranger cannot claim a fresh public deployment by registering first.
    Otherwise the first real (non-demo) user becomes admin.
    """
    email = email.lower().strip()
    if email == "test@atsp.ai":
        return "analyst"  # demo account is never admin
    admin_email = os.environ.get("ATSP_ADMIN_EMAIL", "").lower().strip()
    if admin_email:
        return "admin" if email == admin_email else "analyst"
    return "admin" if existing_non_demo_users == 0 else "analyst"


# ── PER-ACCOUNT THROTTLE ─────────────────────────────────────
# The per-IP limit in server.py does not stop guessing spread over many IPs.
MAX_FAILURES   = 20
FAILURE_WINDOW = 15 * 60   # seconds
_failures: dict = {}
_fail_lock = threading.Lock()


def _recent_failures(key: str) -> list:
    """Caller holds _fail_lock."""
    now = time.time()
    if len(_failures) > 10_000:
        for k in [k for k, v in _failures.items() if now - v[-1] > FAILURE_WINDOW]:
            del _failures[k]
    return [t for t in _failures.get(key, []) if now - t < FAILURE_WINDOW]


def _is_locked(key: str) -> bool:
    with _fail_lock:
        return len(_recent_failures(key)) >= MAX_FAILURES


def _note_failure(key: str):
    with _fail_lock:
        _failures[key] = _recent_failures(key) + [time.time()]


def _clear_failures(key: str):
    with _fail_lock:
        _failures.pop(key, None)


_DUMMY_HASH = "00" * PBKDF2_DK_LEN + ":" + "00" * 16
LOCKED_MSG  = "Too many failed attempts for this account. Try again in 15 minutes."


def change_password(user_id: str, current: str, new: str, token: str, ip: str = None) -> Tuple[bool, str]:
    """Change the password and sign out every other device."""
    user = get_user_by_id(user_id)
    key  = (user or {}).get("email", "").lower()
    if not user or _is_locked(key):
        return False, LOCKED_MSG
    if not verify_password(current, user["pw_hash"]):
        _note_failure(key)
        log.warning("Password change rejected", extra={"ip": ip, "user_id": user_id})
        return False, "Current password is incorrect."
    if len(new) < 8:
        return False, "Password must be at least 8 characters."
    if new == current:
        return False, "Choose a password you are not using now."
    update_user(user_id, pw_hash=hash_password(new))
    delete_user_sessions(user_id, keep_token=token)
    log.warning("Password changed", extra={"ip": ip, "user_id": user_id})
    return True, "Password changed. Other devices were signed out."


def login(email: str, password: str, ip: str = None) -> Tuple[bool, str, Optional[dict]]:
    email = email.strip().lower()
    if _is_locked(email):
        # Same answer whether or not the account exists.
        log.warning("Login blocked, too many failures: %s", email[:254], extra={"ip": ip})
        return False, LOCKED_MSG, None
    user = get_user_by_email(email)
    if not user:
        verify_password(password, _DUMMY_HASH)  # same work, so timing does not reveal accounts
        _note_failure(email)
        log.warning("Login failed — unknown email: %s", email, extra={"ip": ip})
        return False, "Invalid email or password.", None

    if not verify_password(password, user["pw_hash"]):
        _note_failure(email)
        log.warning("Login failed — wrong password: %s", email, extra={"ip": ip, "user_id": user["id"]})
        return False, "Invalid email or password.", None

    _clear_failures(email)
    if user.get("totp_enabled"):
        # Password alone must NOT yield a session: hand out a short-lived,
        # single-purpose challenge that only /api/auth/2fa/verify accepts.
        challenge = _new_challenge(user["id"])
        log.info("Password OK, 2FA pending: %s", email, extra={"ip": ip, "user_id": user["id"]})
        return True, "2FA code required.", {"requires_2fa": True, "challenge": challenge}

    return True, "Login successful.", _session_payload(user, create_session(user["id"], ip), email, ip)


def _session_payload(user: dict, token: str, email: str, ip: str) -> dict:
    log.info("User logged in: %s", email, extra={"ip": ip, "user_id": user["id"]})
    return {
        "id": user["id"], "user_id": user["id"],
        "email": user["email"], "name": user["name"],
        "role": user["role"], "lang": user.get("lang","en"),
        "theme": user.get("theme","dark"), "token": token,
        "totp_enabled": bool(user.get("totp_enabled")),
    }


# ── 2FA LOGIN CHALLENGES ─────────────────────────────────────
CHALLENGE_TTL      = 300   # seconds
CHALLENGE_ATTEMPTS = 5
_challenges: dict = {}
_ch_lock = threading.Lock()
_last_totp_step: dict = {}   # user id -> step of the last code used to sign in


def _new_challenge(user_id: str) -> str:
    now = time.time()
    tok = secrets.token_urlsafe(32)
    with _ch_lock:
        for k in [k for k, v in _challenges.items() if v["exp"] < now]:
            del _challenges[k]
        _challenges[tok] = {"user_id": user_id, "exp": now + CHALLENGE_TTL, "tries": 0}
    return tok


def complete_2fa_login(challenge: str, code: str, ip: str = None) -> Tuple[bool, str, Optional[dict]]:
    from app.totp import match_totp
    with _ch_lock:
        ch = _challenges.get(challenge or "")
        if not ch or ch["exp"] < time.time():
            _challenges.pop(challenge or "", None)
            return False, "Login challenge expired. Sign in again.", None
        ch["tries"] += 1
        if ch["tries"] > CHALLENGE_ATTEMPTS:
            del _challenges[challenge]
            log.warning("2FA challenge locked after too many attempts", extra={"ip": ip, "user_id": ch["user_id"]})
            return False, "Too many invalid codes. Sign in again.", None
    user = get_user_by_id(ch["user_id"])
    step = match_totp(user.get("totp_secret") or "", code) if user and user.get("totp_enabled") else None
    with _ch_lock:
        # A code signs in once: one seen over somebody's shoulder is useless afterwards.
        if step is not None and step <= _last_totp_step.get(ch["user_id"], 0):
            step = None
        if step is not None:
            _last_totp_step[ch["user_id"]] = step
    if step is None:
        log.warning("2FA code rejected", extra={"ip": ip, "user_id": ch["user_id"]})
        return False, "Invalid 2FA code. Try again.", None
    with _ch_lock:
        _challenges.pop(challenge, None)
    return True, "Login successful.", _session_payload(user, create_session(user["id"], ip), user["email"], ip)


def logout(token: str, ip: str = None):
    sess = get_session(token)
    if sess:
        delete_session(token)
        log.info("User logged out: %s", sess.get("email"), extra={"ip": ip, "user_id": sess.get("user_id")})


def authenticate(token: str) -> Optional[dict]:
    """Return session dict or None."""
    return get_session(token)
