"""
ATSP — 8-engine Arabic steganography detection pipeline
"""
import math
import unicodedata
from typing import List, Dict, Any, Optional

# ── UNICODE CONSTANTS ──────────────────────────────────────────
ZW_MAP = {
    0x200B: "Zero Width Space",  0x200C: "ZWNJ",
    0x200D: "ZWJ",               0x200E: "LTR Mark",
    0x200F: "RTL Mark",          0xFEFF: "BOM/ZWNBS",
    0x2060: "Word Joiner",       0x2061: "Func Application",
    0x2062: "Invisible Times",   0x2063: "Invisible Separator",
}

DIACRITICS = {
    "\u064E": "Fatha",    "\u064F": "Damma",   "\u0650": "Kasra",
    "\u0651": "Shadda",   "\u0652": "Sukun",   "\u0653": "Maddah",
    "\u0654": "Hamza-Up", "\u0655": "Hamza-Dn","\u0670": "Sup Alef",
}

MSA_BASELINE = {
    "Fatha": 2.1, "Damma": 0.8,  "Kasra": 1.4, "Shadda": 0.9,
    "Sukun": 0.3, "Maddah": 0.05,"Hamza-Up": 0.15,
    "Hamza-Dn": 0.05, "Sup Alef": 0.2,
}

ENGINE_WEIGHTS = {
    "zw": 0.26, "kashida": 0.18, "diac": 0.12, "uvars": 0.10,
    "stat": 0.07, "homo": 0.12, "wspc": 0.08, "smix": 0.07,
}

INV_CPS = frozenset(ZW_MAP.keys())
STRIP_CHARS = frozenset(["\u200B","\u200C","\u200D","\u200E","\u200F","\uFEFF","\u2060","\u0640"])


def is_arabic(cp: int) -> bool:
    return (0x0600 <= cp <= 0x06FF or 0x0750 <= cp <= 0x077F or
            0x08A0 <= cp <= 0x08FF or 0xFB50 <= cp <= 0xFDFF or
            0xFE70 <= cp <= 0xFEFF)


def bits_to_ascii(bits: str) -> Optional[str]:
    if not bits or len(bits) < 8:
        return None
    try:
        chars = []
        for i in range(0, len(bits) - 7, 8):
            v = int(bits[i:i+8], 2)
            if v < 32 or v > 126:
                return None
            chars.append(chr(v))
        return "".join(chars) if len(chars) >= 3 else None
    except Exception:
        return None


# ── ENGINE 1: ZERO-WIDTH CHARACTER SCANNER ────────────────────
def engine_zw(text: str) -> Dict:
    anomalies = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp in ZW_MAP:
            anomalies.append({
                "engine": "zw", "pos": i, "cp": cp,
                "name": ZW_MAP[cp], "char": repr(ch), "sev": "HIGH",
                "detail": f"Invisible char U+{cp:04X} at pos {i}"
            })
    # Attempt ZWJ/ZWNJ binary decode
    bits = "".join("1" if c == "\u200D" else "0" if c == "\u200C" else ""
                   for c in text)
    decoded = bits_to_ascii(bits)
    score = min(len(anomalies) / 3.0, 1.0)
    return {
        "id": "zw", "label": "Zero-Width Characters",
        "anomalies": anomalies, "decoded": decoded,
        "score": round(score, 4), "count": len(anomalies),
        "detail": (f"{len(anomalies)} hidden char(s): "
                   f"{', '.join(set(a['name'] for a in anomalies))}"
                   if anomalies else "None detected"),
    }


# ── ENGINE 2: KASHIDA EMBEDDING ───────────────────────────────
def engine_kashida(text: str) -> Dict:
    positions = []
    arabic_count = 0
    for i, ch in enumerate(text):
        cp = ord(ch)
        if ch == "\u0640":
            positions.append(i)
        elif is_arabic(cp):
            arabic_count += 1

    rate = len(positions) / arabic_count if arabic_count else 0
    gaps = [positions[i+1] - positions[i] for i in range(len(positions)-1)]
    decoded = bits_to_ascii("".join("1" if g == 1 else "0" for g in gaps)) if len(positions) >= 8 else None

    BASELINE = 0.003
    score = min((rate / BASELINE) * 0.4, 1.0)
    anomalies = [{
        "engine": "kashida", "pos": p, "cp": 0x0640,
        "name": "Arabic Tatweel", "char": "ـ",
        "sev": "HIGH" if score > 0.5 else "MEDIUM",
        "detail": f"Kashida at pos {p}"
    } for p in positions]

    return {
        "id": "kashida", "label": "Kashida Embedding",
        "anomalies": anomalies, "decoded": decoded,
        "score": round(score, 4), "count": len(positions),
        "rate": round(rate * 1000, 3),
        "detail": (f"{len(positions)} Kashida ({rate*100:.2f}% vs 0.3% baseline)"
                   if positions else "Normal Kashida usage"),
    }


# ── ENGINE 3: DIACRITICS FREQUENCY ANALYSIS ───────────────────
def engine_diac(text: str) -> Dict:
    arabic_len = sum(1 for c in text if is_arabic(ord(c)))
    if arabic_len < 30:
        return {"id": "diac", "label": "Diacritics Frequency",
                "score": 0, "anomalies": [], "count": 0, "breakdown": [],
                "detail": "Insufficient Arabic text (<30 chars)"}

    breakdown = []
    anomalies = []
    for ch, name in DIACRITICS.items():
        cnt  = text.count(ch)
        rate = (cnt / arabic_len) * 1000
        bl   = MSA_BASELINE.get(name, 0.5)
        z    = (rate - bl) / (bl * 0.15 + 0.01)
        bad  = abs(z) > 2.5
        breakdown.append({"name": name, "char": ch, "count": cnt,
                           "rate": round(rate,3), "baseline": bl,
                           "z_score": round(z,3), "anomalous": bad})
        if bad:
            for i, c in enumerate(text):
                if c == ch:
                    anomalies.append({
                        "engine": "diac", "pos": i, "cp": ord(ch),
                        "name": name, "char": ch, "sev": "MEDIUM",
                        "detail": f"{name} z-score={z:.2f}"
                    })
                    if len(anomalies) >= 50:
                        break

    rms = math.sqrt(sum(b["z_score"]**2 for b in breakdown) / len(breakdown))
    bad_types = [b for b in breakdown if b["anomalous"]]
    score = min(rms / 6.0, 1.0)

    return {
        "id": "diac", "label": "Diacritics Frequency",
        "score": round(score, 4), "anomalies": anomalies,
        "breakdown": breakdown, "count": len(bad_types),
        "detail": (f"{len(bad_types)} anomalous: "
                   f"{', '.join(b['name'] for b in bad_types)}"
                   if bad_types else "Within MSA baseline"),
    }


# ── ENGINE 4: UNICODE VARIANT SUBSTITUTION ────────────────────
def engine_uvars(text: str) -> Dict:
    anomalies = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if 0xFB50 <= cp <= 0xFDFF:
            anomalies.append({
                "engine": "uvars", "pos": i, "cp": cp,
                "name": f"Pres.Form-A U+{cp:04X}", "char": ch, "sev": "HIGH",
                "detail": "Arabic Presentation Form-A should not appear in plain text"
            })
        elif 0xFE70 <= cp <= 0xFEFF and cp != 0xFEFF:
            anomalies.append({
                "engine": "uvars", "pos": i, "cp": cp,
                "name": f"Pres.Form-B U+{cp:04X}", "char": ch, "sev": "HIGH",
                "detail": "Arabic Presentation Form-B should not appear in plain text"
            })
        elif cp in (0x06D5, 0x06DD, 0x06DE, 0x06E9):
            anomalies.append({
                "engine": "uvars", "pos": i, "cp": cp,
                "name": f"Rare Arabic U+{cp:04X}", "char": ch, "sev": "MEDIUM",
                "detail": "Rare Arabic character uncommon in natural prose"
            })
    score = min(len(anomalies) / 5.0, 1.0)
    return {
        "id": "uvars", "label": "Unicode Variant Substitution",
        "anomalies": anomalies, "score": round(score, 4), "count": len(anomalies),
        "detail": (f"{len(anomalies)} Presentation-Form char(s)"
                   if anomalies else "Canonical forms only"),
    }


# ── ENGINE 5: STATISTICAL ENTROPY ─────────────────────────────
def engine_stat(text: str) -> Dict:
    from collections import Counter
    freq = Counter(text)
    n    = len(text) or 1
    ent  = -sum((c/n) * math.log2(c/n) for c in freq.values())

    WEIRD = {
        0x00A0: "NBSP", 0x2002: "En-space", 0x2003: "Em-space",
        0x2004: "3/Em-space", 0x2009: "Thin-space",
        0x200A: "Hair-space", 0x3000: "Ideographic-space"
    }
    anomalies = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp in WEIRD:
            anomalies.append({
                "engine": "stat", "pos": i, "cp": cp,
                "name": f"{WEIRD[cp]} U+{cp:04X}", "char": repr(ch), "sev": "MEDIUM",
                "detail": f"Non-standard whitespace at pos {i}"
            })

    score = min(max(0, (ent - 4.8) / 1.5) + (0.2 if anomalies else 0), 1.0)
    return {
        "id": "stat", "label": "Statistical Entropy",
        "entropy": round(ent, 4), "score": round(score, 4),
        "anomalies": anomalies, "count": len(anomalies),
        "detail": (f"Entropy: {ent:.3f} b/char "
                   f"{'↑ ELEVATED' if ent > 4.8 else '(normal 4.2-4.8)'}"
                   f"{f' · {len(anomalies)} space anom.' if anomalies else ''}"),
    }


# ── ENGINE 6: HOMOGLYPH SUBSTITUTION ─────────────────────────
def engine_homo(text: str) -> Dict:
    anomalies = []
    chars = list(text)
    for i, ch in enumerate(chars):
        cp = ord(ch)
        prev_ar = i > 0 and is_arabic(ord(chars[i-1]))
        next_ar = i < len(chars)-1 and is_arabic(ord(chars[i+1]))
        if (prev_ar or next_ar):
            if 0x0400 <= cp <= 0x04FF:
                anomalies.append({
                    "engine": "homo", "pos": i, "cp": cp,
                    "name": "Cyrillic in Arabic context", "char": ch, "sev": "HIGH",
                    "detail": f"Cyrillic U+{cp:04X} adjacent to Arabic text"
                })
            elif 0x0370 <= cp <= 0x03FF:
                anomalies.append({
                    "engine": "homo", "pos": i, "cp": cp,
                    "name": "Greek in Arabic context", "char": ch, "sev": "HIGH",
                    "detail": f"Greek U+{cp:04X} adjacent to Arabic text"
                })
    # Known modifier lookalikes
    KNOWN = {0x02BB: "Modifier Turned Comma", 0x02BC: "Modifier Apostrophe",
              0x00B4: "Acute Accent", 0x02B9: "Prime"}
    for i, ch in enumerate(chars):
        cp = ord(ch)
        if cp in KNOWN:
            anomalies.append({
                "engine": "homo", "pos": i, "cp": cp,
                "name": KNOWN[cp], "char": ch, "sev": "HIGH",
                "detail": f"Known lookalike modifier char U+{cp:04X}"
            })

    score = min(len(anomalies) / 3.0, 1.0)
    return {
        "id": "homo", "label": "Homoglyph Substitution",
        "anomalies": anomalies, "score": round(score, 4), "count": len(anomalies),
        "detail": (f"{len(anomalies)} foreign-script substitution(s)"
                   if anomalies else "No homoglyphs detected"),
    }


# ── ENGINE 7: WHITESPACE ENCODING ────────────────────────────
def engine_wspc(text: str) -> Dict:
    ALT_SPACES = frozenset([0x00A0,0x2002,0x2003,0x2004,0x2005,0x2009,0x200A,0x3000])
    bits   = []
    anomalies = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp == 0x0020:
            bits.append("0")
        elif cp in ALT_SPACES:
            bits.append("1")
            anomalies.append({
                "engine": "wspc", "pos": i, "cp": cp,
                "name": f"Non-std Space U+{cp:04X}", "char": repr(ch), "sev": "MEDIUM",
                "detail": f"Width-encoding space at pos {i}"
            })

    decoded = bits_to_ascii("".join(bits)) if len(bits) >= 8 else None
    score   = min(len(anomalies) / 5.0, 1.0)
    return {
        "id": "wspc", "label": "Whitespace Encoding",
        "anomalies": anomalies, "decoded": decoded,
        "score": round(score, 4), "count": len(anomalies),
        "detail": (f"{len(anomalies)} non-standard space(s) — possible width encoding"
                   if anomalies else "Standard whitespace only"),
    }


# ── ENGINE 8: SCRIPT MIXING ───────────────────────────────────
def engine_smix(text: str) -> Dict:
    anomalies = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp <= 0x20 or is_arabic(cp):
            continue
        if (0x41 <= cp <= 0x7A) or (0xC0 <= cp <= 0x24F):
            continue  # Latin is usually intentional
        if 0x0400 <= cp <= 0x04FF:
            anomalies.append({"engine": "smix", "pos": i, "cp": cp, "name": "Cyrillic",
                               "char": ch, "sev": "HIGH", "detail": f"Cyrillic char U+{cp:04X}"})
        elif 0x0370 <= cp <= 0x03FF:
            anomalies.append({"engine": "smix", "pos": i, "cp": cp, "name": "Greek",
                               "char": ch, "sev": "HIGH", "detail": f"Greek char U+{cp:04X}"})
        elif 0x0590 <= cp <= 0x05FF:
            anomalies.append({"engine": "smix", "pos": i, "cp": cp, "name": "Hebrew",
                               "char": ch, "sev": "HIGH", "detail": f"Hebrew char U+{cp:04X}"})

    score = min(len(anomalies) / 3.0, 1.0)
    return {
        "id": "smix", "label": "Script Mixing",
        "anomalies": anomalies[:30], "score": round(score, 4), "count": len(anomalies),
        "detail": (f"{len(anomalies)} unexpected script char(s)"
                   if anomalies else "Single-script document"),
    }


# ── PAYLOAD DECODER ───────────────────────────────────────────
def decode_payloads(text: str, techniques: List[Dict]) -> List[Dict]:
    payloads = []
    # ZWJ/ZWNJ binary
    bits = "".join("1" if c == "\u200D" else "0" if c == "\u200C" else "" for c in text)
    d = bits_to_ascii(bits)
    if d:
        payloads.append({"method": "ZWJ/ZWNJ Binary", "decoded": d,
                         "confidence": 0.93, "bits_sample": bits[:64]})
    # ZWS/RTL binary
    bits2 = "".join("1" if c == "\u200B" else "0" if c == "\u200F" else "" for c in text)
    d2 = bits_to_ascii(bits2)
    if d2:
        payloads.append({"method": "ZWS/RTL Mark Binary", "decoded": d2,
                         "confidence": 0.88, "bits_sample": bits2[:64]})
    # Kashida
    ka = next((t for t in techniques if t["id"] == "kashida"), None)
    if ka and ka.get("decoded"):
        payloads.append({"method": "Kashida Gap Encoding", "decoded": ka["decoded"],
                         "confidence": 0.80})
    # Whitespace
    ws = next((t for t in techniques if t["id"] == "wspc"), None)
    if ws and ws.get("decoded"):
        payloads.append({"method": "Whitespace Width Binary", "decoded": ws["decoded"],
                         "confidence": 0.75})
    # Diacritics presence
    diac_bits = "".join("1" if c in DIACRITICS else "" for c in text)[:80]
    d3 = bits_to_ascii(diac_bits)
    if d3:
        payloads.append({"method": "Diacritic Presence Binary", "decoded": d3,
                         "confidence": 0.52})
    return payloads


# ── AGGREGATE SCORER ──────────────────────────────────────────
def aggregate_score(techniques: List[Dict]) -> float:
    return min(sum(t.get("score", 0) * ENGINE_WEIGHTS.get(t["id"], 0.05)
                   for t in techniques), 1.0)


# ── STRIP STEGANOGRAPHY ───────────────────────────────────────
def strip_stego(text: str) -> str:
    return "".join(c for c in text if c not in STRIP_CHARS)


# ── FULL PIPELINE ─────────────────────────────────────────────
def run_analysis(text: str) -> Dict:
    """Run all 8 engines and return consolidated result."""
    engines = [
        engine_zw, engine_kashida, engine_diac, engine_uvars,
        engine_stat, engine_homo, engine_wspc, engine_smix
    ]
    techniques = [eng(text) for eng in engines]
    all_anomalies = []
    for t in techniques:
        for a in t.get("anomalies", []):
            all_anomalies.append(a)

    score   = aggregate_score(techniques)
    verdict = ("CRITICAL" if score > 0.85 else "HIGH" if score > 0.7
               else "MEDIUM" if score > 0.4 else "LOW" if score > 0.1 else "CLEAN")
    payloads = decode_payloads(text, techniques)
    clean    = strip_stego(text)

    return {
        "techniques":    techniques,
        "all_anomalies": all_anomalies,
        "score":         round(score, 4),
        "verdict":       verdict,
        "payloads":      payloads,
        "clean":         clean,
        "char_count":    len(text),
        "anomaly_count": len(all_anomalies),
    }


# ── LOCAL AI FALLBACK (no API key needed) ─────────────────────
def local_forensic_analysis(result: dict) -> dict:
    """
    Rule-based forensic commentary that works without any API key.
    Produces the same JSON structure as the Anthropic API response.
    """
    score     = result.get("score", 0)
    verdict   = result.get("verdict", "CLEAN")
    techniques = result.get("techniques", [])
    payloads   = result.get("payloads", [])
    anomalies  = result.get("all_anomalies", [])

    by_id = {t["id"]: t for t in techniques}

    # Determine primary technique
    ranked = sorted(techniques, key=lambda t: t.get("score",0), reverse=True)
    top    = ranked[0] if ranked else {}
    primary_technique = None
    if top.get("score", 0) > 0.1:
        primary_technique = top.get("label","Unknown")

    # Build key findings
    findings = []
    if by_id.get("zw",{}).get("count",0) > 0:
        n = by_id["zw"]["count"]
        findings.append(f"Detected {n} zero-width character(s) (U+200B–200F/FEFF) — these are physically impossible to type accidentally and indicate deliberate encoding.")
    if by_id.get("kashida",{}).get("count",0) > 0:
        n = by_id["kashida"]["count"]
        r = by_id["kashida"].get("rate","?")
        findings.append(f"Found {n} Kashida (Tatweel U+0640) characters at {r}/1000 chars vs natural Arabic baseline of ~3/1000 — consistent with gap-pattern binary encoding.")
    if by_id.get("diac",{}).get("count",0) > 0:
        findings.append(f"{by_id['diac']['count']} diacritic type(s) deviate beyond ±2.5σ from Modern Standard Arabic corpus baselines — presence/absence pattern may encode binary data.")
    if by_id.get("uvars",{}).get("count",0) > 0:
        findings.append(f"Arabic Presentation Forms (U+FB50–FDFF) detected — these forms should not appear in plain-text Arabic documents and indicate Unicode substitution encoding.")
    if by_id.get("homo",{}).get("count",0) > 0:
        findings.append(f"Foreign-script characters (Cyrillic/Greek) found adjacent to Arabic text — known homoglyph substitution technique that bypasses character-class filters.")
    if by_id.get("wspc",{}).get("count",0) > 0:
        findings.append(f"Non-standard whitespace characters (NBSP, em-space) detected — width-based binary encoding uses alternating space widths as a covert channel.")
    if payloads:
        p = payloads[0]
        findings.append(f"Possible hidden payload decoded via {p.get('method','?')}: \"{p.get('decoded','')}\" (confidence: {round(p.get('confidence',0)*100)}%).")

    # Entropy comment
    stat = by_id.get("stat",{})
    ent  = float(stat.get("entropy", 0))
    if ent > 4.8:
        findings.append(f"Shannon entropy {ent:.3f} b/char exceeds the 4.8 b/char ceiling for natural Arabic prose — elevated diversity is consistent with embedded encrypted bytes.")
    if not findings:
        findings.append("No significant steganographic indicators detected. Character distribution, diacritics frequency, and Unicode usage all fall within normal Arabic prose ranges.")

    # Recommended actions
    actions = []
    if score > 0.7:
        actions.append("Isolate this document and initiate a formal forensic investigation. Do not distribute further.")
        actions.append("Use the Diff view to identify every anomalous character position.")
        actions.append("Attempt payload decryption using known keys or brute-force the password.")
        actions.append("Cross-reference sender metadata, timestamps, and associated documents for pattern analysis.")
    elif score > 0.4:
        actions.append("Flag for secondary review. Run comparison analysis against other documents from the same source.")
        actions.append("Check for pattern consistency — multiple documents with similar anomaly positions suggest systematic encoding.")
        actions.append("Retain original document with forensic hash (SHA-256) before any further processing.")
    else:
        actions.append("Document appears clean. Archive with SHA-256 integrity hash for audit trail.")
        actions.append("Periodic re-analysis recommended if document is part of an ongoing investigation.")

    # Overall assessment
    if score > 0.85:
        assessment = (f"HIGH CONFIDENCE steganographic content detected (score {round(score*100)}%). "
                      f"The primary technique appears to be {primary_technique or 'multi-layer encoding'}. "
                      f"Multiple engines flagged simultaneous anomalies, which significantly reduces the probability of false positive.")
    elif score > 0.7:
        assessment = (f"Strong steganographic indicators present (score {round(score*100)}%). "
                      f"The dominant technique is {primary_technique or 'unknown'}. "
                      f"Anomaly patterns are consistent with deliberate data embedding rather than natural Arabic variation.")
    elif score > 0.4:
        assessment = (f"Moderate steganographic indicators (score {round(score*100)}%). "
                      f"The text shows statistical anomalies in {primary_technique or 'one or more encoding channels'}, "
                      f"but confidence is insufficient for definitive classification without additional context.")
    elif score > 0.1:
        assessment = (f"Low-level anomalies detected (score {round(score*100)}%). "
                      f"The text exhibits minor statistical deviations that may reflect natural variation, "
                      f"dialect differences, or low-density steganographic encoding.")
    else:
        assessment = (f"No steganographic indicators detected (score {round(score*100)}%). "
                      f"All eight detection engines returned scores within normal baseline ranges for natural Arabic prose.")

    return {
        "overall_assessment":    assessment,
        "most_likely_technique": primary_technique,
        "decoded_payload_guess": payloads[0].get("decoded") if payloads else None,
        "key_findings":          findings,
        "recommended_actions":   actions,
        "risk_level":            verdict if verdict != "CLEAN" else "LOW",
        "source":                "local_engine",  # distinguish from Anthropic
    }
