"""
ATSP — TOTP Two-Factor Authentication (RFC 6238, pure stdlib)
Compatible with Google Authenticator, Authy, 1Password, etc.
"""
import hmac
import hashlib
import struct
import time
import base64
import secrets
import io
from typing import Tuple

try:
    import qrcode
    HAS_QRCODE = True
except ImportError:
    HAS_QRCODE = False


def generate_secret() -> str:
    """Generate a 20-byte Base32-encoded TOTP secret."""
    raw = secrets.token_bytes(20)
    return base64.b32encode(raw).decode().rstrip("=")


def _hotp(secret: str, counter: int) -> int:
    """HMAC-based OTP (RFC 4226)."""
    key = base64.b32decode(secret.upper() + "=" * ((8 - len(secret) % 8) % 8))
    msg = struct.pack(">Q", counter)
    h   = hmac.new(key, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code   = struct.unpack(">I", h[offset:offset+4])[0] & 0x7FFFFFFF
    return code % 1_000_000


def get_totp(secret: str, at: float = None) -> str:
    """Return 6-digit TOTP for the current 30-second window."""
    t = int((at or time.time()) // 30)
    return f"{_hotp(secret, t):06d}"


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    """
    Verify a TOTP code, allowing ±window steps to handle clock skew.
    window=1 means current + previous + next step (±30 seconds).
    """
    if not code or len(code.strip()) != 6:
        return False
    t = int(time.time() // 30)
    for delta in range(-window, window + 1):
        if f"{_hotp(secret, t + delta):06d}" == code.strip():
            return True
    return False


def get_provisioning_uri(secret: str, email: str, issuer: str = "ATSP") -> str:
    """Return the otpauth:// URI for QR code scanning."""
    from urllib.parse import quote
    return (f"otpauth://totp/{quote(issuer)}:{quote(email)}"
            f"?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30")


def generate_qr_data_url(uri: str) -> str:
    """Return a base64 data URL of the QR code PNG, or empty string."""
    if not HAS_QRCODE:
        return ""
    try:
        buf = io.BytesIO()
        try:
            import PIL  # noqa: F401
            qr  = qrcode.QRCode(box_size=6, border=2)
            qr.add_data(uri)
            qr.make(fit=True)
            qr.make_image(fill_color="black", back_color="white").save(buf, format="PNG")
        except ImportError:
            # No Pillow (e.g. the Android build): pure-Python PNG via pypng.
            from qrcode.image.pure import PyPNGImage
            qr  = qrcode.QRCode(box_size=6, border=2, image_factory=PyPNGImage)
            qr.add_data(uri)
            qr.make(fit=True)
            qr.make_image().save(buf)
        b64 = base64.b64encode(buf.getvalue()).decode()
        return f"data:image/png;base64,{b64}"
    except Exception:
        return ""
