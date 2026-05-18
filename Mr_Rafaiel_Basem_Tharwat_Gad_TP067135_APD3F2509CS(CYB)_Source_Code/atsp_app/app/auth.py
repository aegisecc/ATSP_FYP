"""
ATSP — Authentication: PBKDF2-SHA256 password hashing + session tokens
"""
import hashlib
import hmac
import secrets
import re
from typing import Optional, Tuple
from app.database import (
    create_user, get_user_by_email, create_session,
    get_session, delete_session, get_user_by_id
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
        # First real (non-demo) human user becomes admin
        _is_demo = email.lower().strip() == "test@atsp.ai"
        if _is_demo:
            role = "analyst"  # demo account is never admin
        else:
            from app.database import _conn as _dbc2
            _cx = _dbc2()
            non_demo = _cx.execute(
                "SELECT COUNT(*) FROM users WHERE email != 'test@atsp.ai' COLLATE NOCASE"
            ).fetchone()[0]
            _cx.close()
            role = "admin" if non_demo == 0 else "analyst"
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


def login(email: str, password: str, ip: str = None) -> Tuple[bool, str, Optional[dict]]:
    user = get_user_by_email(email)
    if not user:
        log.warning("Login failed — unknown email: %s", email, extra={"ip": ip})
        return False, "Invalid email or password.", None

    if not verify_password(password, user["pw_hash"]):
        log.warning("Login failed — wrong password: %s", email, extra={"ip": ip, "user_id": user["id"]})
        return False, "Invalid email or password.", None

    token = create_session(user["id"], ip)
    log.info("User logged in: %s", email, extra={"ip": ip, "user_id": user["id"]})
    return True, "Login successful.", {
        "id": user["id"], "user_id": user["id"],
        "email": user["email"], "name": user["name"],
        "role": user["role"], "lang": user.get("lang","en"),
        "theme": user.get("theme","dark"), "token": token
    }


def logout(token: str, ip: str = None):
    sess = get_session(token)
    if sess:
        delete_session(token)
        log.info("User logged out: %s", sess.get("email"), extra={"ip": ip, "user_id": sess.get("user_id")})


def authenticate(token: str) -> Optional[dict]:
    """Return session dict or None."""
    return get_session(token)
