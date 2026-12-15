"""
ATSP — AES-256-GCM with 4 Arabic steganographic embedding methods.

Cover text requirements (AES overhead ~60 bytes = ~480 bits):
  ZWJ/ZWNJ  : any Arabic text (bits distributed across all words)
  Kashida    : needs 500+ Arabic letters  
  Diacritics : needs 500+ Arabic letters  
  Whitespace : needs 500+ word gaps (long text)
  
All samples use demo_password_123 as the password.
"""
import os, base64, re, logging
from typing import Tuple, Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from app.logger_setup import get_logger

log = get_logger("atsp.crypto")
PBKDF2_ITERS, SALT_LEN, IV_LEN = 100_000, 16, 12

METHODS = {
    "zwj":        "ZWJ / ZWNJ (Zero-Width)",
    "kashida":    "Kashida (Arabic Tatweel)",
    "diacritics": "Diacritics (Fatha / Sukun)",
    "whitespace": "Whitespace (En-space / Thin-space)",
}
ZWJ, ZWNJ     = "\u200D", "\u200C"
KA             = "\u0640"
FATHA, SUKUN  = "\u064E", "\u0652"
EN_SP, TH_SP  = "\u2002", "\u2009"
METHOD_IDS = {"zwj":1,"kashida":2,"diacritics":3,"whitespace":4}
ID_METHODS = {v:k for k,v in METHOD_IDS.items()}


# ── AES-256-GCM ───────────────────────────────────────────────
def _kdf(pw, salt):
    return PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=salt,
                      iterations=PBKDF2_ITERS).derive(pw.encode())

def aes_encrypt(plain, pw):
    s,iv = os.urandom(SALT_LEN), os.urandom(IV_LEN)
    return s + iv + AESGCM(_kdf(pw,s)).encrypt(iv, plain.encode(), None)

def aes_decrypt(data, pw):
    if len(data)<SALT_LEN+IV_LEN+16: raise ValueError("Payload too short.")
    s,iv,ct = data[:SALT_LEN], data[SALT_LEN:SALT_LEN+IV_LEN], data[SALT_LEN+IV_LEN:]
    try:    return AESGCM(_kdf(pw,s)).decrypt(iv,ct,None).decode()
    except: raise ValueError("Decryption failed — wrong password or corrupted data.")

def _b2bits(b): return "".join(f"{x:08b}" for x in b)
def _bits2bytes(s):
    n = len(s)//8
    return bytes(int(s[i*8:(i+1)*8],2) for i in range(n))


# ── HEADER ────────────────────────────────────────────────────
def _mkhdr(payload, method):
    mid = METHOD_IDS.get(method, 1); L = len(payload)
    lb  = bytes([(L>>24)&0xFF,(L>>16)&0xFF,(L>>8)&0xFF,L&0xFF])
    ck  = (0xA7^mid^lb[0]^lb[1]^lb[2]^lb[3])&0xFF
    return bytes([0xA7,mid])+lb+bytes([0xA5,ck])+payload

def _rdhdr(data):
    if len(data)>=8 and data[0]==0xA7 and data[6]==0xA5:
        mid = data[1]; L = (data[2]<<24)|(data[3]<<16)|(data[4]<<8)|data[5]
        raw = data[8:8+L]
        if len(raw)==L: return ID_METHODS.get(mid,"zwj"), raw
    return "zwj", data


# ── METHOD 1: ZWJ/ZWNJ ────────────────────────────────────────
def embed_zwj(payload, cover):
    bits  = _b2bits(payload)
    zw    = "".join(ZWJ if b=="1" else ZWNJ for b in bits)
    words = cover.split(" ")
    if not words: return cover+zw
    chunk = max(1,(len(zw)+len(words)-1)//len(words))
    out,z = [],0
    for i,w in enumerate(words):
        out.append(w)
        if z<len(zw): out.append(zw[z:z+chunk]); z+=chunk
        if i<len(words)-1: out.append(" ")
    return "".join(out)

def extract_zwj(text):
    bits = "".join("1" if c==ZWJ else "0" if c==ZWNJ else "" for c in text)
    if len(bits)<64: return None
    raw = _bits2bytes(bits)
    if len(raw)>=8 and raw[0]==0xA7 and raw[6]==0xA5:
        L = (raw[2]<<24)|(raw[3]<<16)|(raw[4]<<8)|raw[5]
        if len(raw)>=8+L: return raw[:8+L]
    return raw


# ── METHOD 2: KASHIDA (single-pass, no offset errors) ─────────
def embed_kashida(payload, cover):
    bits   = _b2bits(payload)
    ar_pos = [i for i,c in enumerate(cover)
              if "\u0600"<=c<="\u06FF" and c!=KA]
    if len(ar_pos) < len(bits):
        log.warning("Kashida: need %d Arabic letters but cover has %d — ZWJ fallback",
                    len(bits), len(ar_pos))
        return embed_zwj(payload, cover)
    # Build encode map: original_position -> insertion_string
    enc = {ar_pos[i]: (KA if bits[i]=="1" else KA+KA) for i in range(len(bits))}
    out = []
    for i,c in enumerate(cover):
        out.append(c)
        if i in enc:
            out.append(enc[i])
    return "".join(out)

def extract_kashida(text):
    bits, i, chars = [], 0, list(text)
    while i < len(chars):
        c = chars[i]
        if "\u0600"<=c<="\u06FF" and c!=KA:
            j,n = i+1, 0
            while j<len(chars) and chars[j]==KA: n+=1; j+=1
            if   n==1: bits.append("1"); i=j; continue
            elif n==2: bits.append("0"); i=j; continue
        i+=1
    if len(bits)<64: return None
    bits_str = "".join(bits)
    raw = _bits2bytes(bits_str)
    if len(raw)>=8 and raw[0]==0xA7 and raw[6]==0xA5:
        L = (raw[2]<<24)|(raw[3]<<16)|(raw[4]<<8)|raw[5]
        if len(raw)>=8+L: return raw[:8+L]
    return raw


# ── METHOD 3: DIACRITICS (single-pass) ────────────────────────
def embed_diacritics(payload, cover):
    bits   = _b2bits(payload)
    clean  = re.sub(r"[\u064B-\u065F\u0670]", "", cover)
    ar_pos = [i for i,c in enumerate(clean) if "\u0600"<=c<="\u06FF"]
    if len(ar_pos) < len(bits):
        log.warning("Diacritics: need %d, have %d — ZWJ fallback", len(bits), len(ar_pos))
        return embed_zwj(payload, cover)
    enc = {ar_pos[i]: (FATHA if bits[i]=="1" else SUKUN) for i in range(len(bits))}
    out = []
    for i,c in enumerate(clean):
        out.append(c)
        if i in enc: out.append(enc[i])
    return "".join(out)

def extract_diacritics(text):
    bits_str = "".join("1" if c==FATHA else "0" if c==SUKUN else "" for c in text)
    if len(bits_str)<64: return None
    raw = _bits2bytes(bits_str)
    if len(raw)>=8 and raw[0]==0xA7 and raw[6]==0xA5:
        L = (raw[2]<<24)|(raw[3]<<16)|(raw[4]<<8)|raw[5]
        if len(raw)>=8+L: return raw[:8+L]
    return raw


# ── METHOD 4: WHITESPACE ──────────────────────────────────────
def embed_whitespace(payload, cover):
    bits  = _b2bits(payload)
    words = cover.split(" ")
    gaps  = len(words)-1
    if gaps < len(bits):
        log.warning("Whitespace: need %d gaps, have %d — ZWJ fallback", len(bits), gaps)
        return embed_zwj(payload, cover)
    out = []
    for i,w in enumerate(words):
        out.append(w)
        if i < len(words)-1:
            out.append(EN_SP if i<len(bits) and bits[i]=="1" else
                        TH_SP if i<len(bits) else " ")
    return "".join(out)

def extract_whitespace(text):
    bits_str = "".join("1" if c==EN_SP else "0" if c==TH_SP else "" for c in text)
    if len(bits_str)<64: return None
    raw = _bits2bytes(bits_str)
    if len(raw)>=8 and raw[0]==0xA7 and raw[6]==0xA5:
        L = (raw[2]<<24)|(raw[3]<<16)|(raw[4]<<8)|raw[5]
        if len(raw)>=8+L: return raw[:8+L]
    return raw


# ── DISPATCH ──────────────────────────────────────────────────
EMBED_FNS   = {"zwj":embed_zwj,"kashida":embed_kashida,
               "diacritics":embed_diacritics,"whitespace":embed_whitespace}
EXTRACT_FNS = {"zwj":extract_zwj,"kashida":extract_kashida,
               "diacritics":extract_diacritics,"whitespace":extract_whitespace}


def encrypt_and_embed(secret_msg, cover_text, password, method="zwj"):
    if not cover_text.strip(): raise ValueError("Cover text cannot be empty.")
    if not secret_msg.strip(): raise ValueError("Secret message cannot be empty.")
    if len(password)<8:        raise ValueError("Password must be at least 8 characters.")
    method  = method if method in EMBED_FNS else "zwj"
    payload = _mkhdr(aes_encrypt(secret_msg, password), method)
    have, unit = _available(cover_text, method)
    if have < len(payload) * 8:
        # Never silently switch channels: the caller asked for a specific
        # method and the header would otherwise mislabel the payload.
        raise ValueError(
            f"Cover text too short for {METHODS[method]}: the encrypted payload needs "
            f"{len(payload)*8} {unit} but the cover only has {have}. "
            f"Use a longer cover text, a shorter message, or the ZWJ/ZWNJ method.")
    stego   = EMBED_FNS[method](payload, cover_text)
    log.info("Embedded %d bytes via \'%s\'", len(payload), method)
    return stego, len(payload), method


def _available(cover, method):
    """(number of carrier slots in cover, unit name) for a method."""
    if method == "kashida":
        return sum(1 for c in cover if "؀" <= c <= "ۿ" and c != KA), "Arabic letters"
    if method == "diacritics":
        clean = re.sub(r"[ً-ٰٟ]", "", cover)
        return sum(1 for c in clean if "؀" <= c <= "ۿ"), "Arabic letters"
    if method == "whitespace":
        return max(len(cover.split(" ")) - 1, 0), "word gaps"
    return 10**9, "bits"  # ZWJ spreads over any cover


def capacity(cover, method="zwj"):
    """Max secret-message length in bytes (UTF-8) that fits in cover for method."""
    have, _ = _available(cover, method)
    overhead = 8 + SALT_LEN + IV_LEN + 16  # header + salt + nonce + GCM tag
    return max(have // 8 - overhead, 0)


def extract_and_decrypt(stego_text, password):
    for method, fn in EXTRACT_FNS.items():
        raw = fn(stego_text)
        if not raw or len(raw)<SALT_LEN+IV_LEN+16: continue
        det, payload = _rdhdr(raw)
        if payload is not raw:
            try:
                pt = aes_decrypt(payload, password)
                log.info("Decrypted via \'%s\'", det)
                return pt, det
            except ValueError: pass
        try:
            pt = aes_decrypt(raw, password)
            log.info("Decrypted via \'%s\' (raw)", method)
            return pt, method
        except ValueError: pass
    raise ValueError(
        "No hidden data found or wrong password.\n"
        "Supported: ZWJ/ZWNJ, Kashida, Diacritics, Whitespace."
    )


def generate_aes_key():
    raw = os.urandom(32)
    return {"kty":"oct","alg":"A256GCM",
            "k":base64.urlsafe_b64encode(raw).rstrip(b"=").decode(),
            "key_ops":["encrypt","decrypt"]}

def jwk_to_password(jwk):
    return base64.urlsafe_b64decode(jwk["k"]+"==").hex()
