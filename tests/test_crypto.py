"""AES-GCM + embedding round trips and capacity handling."""
import pytest

from conftest import sample
from app.crypto_module import encrypt_and_embed, extract_and_decrypt, capacity

PW = "demo_password_123"
SECRET = "Operation details: الساعة الثالثة"  # non-ASCII on purpose


def _long_cover():
    return " ".join([sample("1_clean.txt").strip()] * 12)


@pytest.mark.parametrize("method", ["zwj", "kashida", "diacritics", "whitespace"])
def test_round_trip(method):
    stego, n, used = encrypt_and_embed(SECRET, _long_cover(), PW, method)
    assert used == method
    pt, detected = extract_and_decrypt(stego, PW)
    assert pt == SECRET
    assert detected == method


@pytest.mark.parametrize("method", ["zwj", "kashida", "diacritics", "whitespace"])
def test_wrong_password_rejected(method):
    stego, _, _ = encrypt_and_embed(SECRET, _long_cover(), PW, method)
    with pytest.raises(ValueError):
        extract_and_decrypt(stego, "not-the-password")


@pytest.mark.parametrize("method", ["kashida", "diacritics", "whitespace"])
def test_short_cover_errors_instead_of_silent_fallback(method):
    # Regression: these used to fall back to ZWJ while still reporting `method`.
    with pytest.raises(ValueError, match="too short"):
        encrypt_and_embed(SECRET, sample("1_clean.txt"), PW, method)


def test_capacity_is_consistent_with_embedding():
    cover = _long_cover()
    cap = capacity(cover, "kashida")
    assert cap > 0
    encrypt_and_embed("x" * cap, cover, PW, "kashida")
    with pytest.raises(ValueError):
        encrypt_and_embed("x" * (cap + 1), cover, PW, "kashida")


def test_cover_text_is_preserved_visibly():
    from app.engines import strip_stego
    cover = _long_cover()
    stego, _, _ = encrypt_and_embed(SECRET, cover, PW, "zwj")
    assert strip_stego(stego) == cover
