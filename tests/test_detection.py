"""Detection quality: clean text stays clean, every embedding method is caught."""
import pytest

from conftest import sample
from app.engines import run_analysis, aggregate_score
from app.crypto_module import encrypt_and_embed

PW = "demo_password_123"

# Correctly vocalised classical text (Al-Fatiha): dense, legitimate diacritics.
FATIHA = ("بِسْمِ اللَّهِ الرَّحْمَٰنِ الرَّحِيمِ الْحَمْدُ لِلَّهِ رَبِّ الْعَالَمِينَ الرَّحْمَٰنِ "
          "الرَّحِيمِ مَالِكِ يَوْمِ الدِّينِ إِيَّاكَ نَعْبُدُ وَإِيَّاكَ نَسْتَعِينُ اهْدِنَا الصِّرَاطَ "
          "الْمُسْتَقِيمَ صِرَاطَ الَّذِينَ أَنْعَمْتَ عَلَيْهِمْ غَيْرِ الْمَغْضُوبِ عَلَيْهِمْ وَلَا الضَّالِّينَ")

# Vocalised MSA prose with tanween written on the alef (a common style).
MSA_VOCALISED = ("ذَهَبَ الطَّالِبُ إِلَى الْمَدْرَسَةِ صَبَاحاً، وَقَرَأَ كِتَاباً جَدِيداً عَنْ تَارِيخِ "
                 "الْعَرَبِ، ثُمَّ كَتَبَ مَقَالَةً قَصِيرَةً عَنْ أَهَمِّيَّةِ الْعِلْمِ فِي حَيَاةِ الْإِنْسَانِ.")

# Legitimate typographic kashida: elongation between two joining letters.
KASHIDA_TITLE = sample("1_clean.txt") + " السـلام عليـكم ورحمـة الله"


@pytest.mark.parametrize("text", [
    sample("1_clean.txt"),
    FATIHA,
    MSA_VOCALISED,
    "﻿" + sample("1_clean.txt"),                    # leading BOM
    sample("1_clean.txt").replace(". ", ".‏ ", 3),   # a few RTL marks
    KASHIDA_TITLE,
], ids=["unvocalised", "fatiha", "msa_vocalised", "bom", "rtl_marks", "legit_kashida"])
def test_clean_text_is_not_flagged(text):
    r = run_analysis(text)
    assert r["verdict"] in ("CLEAN", "LOW"), (r["verdict"], r["score"],
        [(t["id"], t["score"], t["detail"]) for t in r["techniques"] if t["score"]])


@pytest.mark.parametrize("name", [
    "2_kashida_hidden.txt", "3_zwj_hidden.txt", "4_diacritics_hidden.txt",
    "4b_whitespace_hidden.txt", "5_multi_layer.txt",
])
def test_bundled_stego_samples_are_flagged(name):
    r = run_analysis(sample(name))
    assert r["verdict"] in ("HIGH", "CRITICAL"), (r["verdict"], r["score"])


def _long_cover():
    base = sample("1_clean.txt").strip()
    return " ".join([base] * 12)


@pytest.mark.parametrize("method", ["zwj", "kashida", "diacritics", "whitespace"])
def test_own_embeddings_are_detected(method):
    stego, _, used = encrypt_and_embed("meet at the old bridge at dawn", _long_cover(), PW, method)
    assert used == method
    r = run_analysis(stego)
    assert r["verdict"] in ("HIGH", "CRITICAL"), (method, r["verdict"], r["score"])


def test_single_strong_engine_reaches_high():
    # Regression: the old weighted *sum* capped a maxed zero-width engine at 0.26 (LOW).
    techniques = [{"id": "zw", "score": 1.0}] + [
        {"id": i, "score": 0.0} for i in ("kashida", "diac", "uvars", "stat", "homo", "wspc", "smix")]
    assert aggregate_score(techniques) > 0.85


def test_weak_heuristics_alone_stay_low():
    techniques = [{"id": "stat", "score": 1.0}, {"id": "smix", "score": 0.3}]
    assert aggregate_score(techniques) < 0.4
