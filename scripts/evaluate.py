#!/usr/bin/env python3
"""
Reproducible detection benchmark for the 8-engine pipeline.

    python scripts/evaluate.py [--trials 50] [--seed 7] [--threshold 0.7]

Builds a labelled corpus from the bundled samples:
  * clean:  random windows of the clean sample (unvocalised MSA), the same
            windows with a BOM / RTL marks / legitimate kashida added, and two
            correctly vocalised texts;
  * stego:  random secrets (4-60 chars) embedded with each of the 4 methods
            into random covers drawn from the clean text.
A document counts as "detected" when its score >= threshold (default 0.7 = HIGH).

Limitation: the clean material is a single MSA source, so false-positive
rates on other genres/dialects are not measured here. Add more .txt files to
--clean-dir to widen it.
"""
import argparse
import random
import string
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.engines import run_analysis                     # noqa: E402
from app.crypto_module import encrypt_and_embed, METHODS  # noqa: E402

VOCALISED = [
    "بِسْمِ اللَّهِ الرَّحْمَٰنِ الرَّحِيمِ الْحَمْدُ لِلَّهِ رَبِّ الْعَالَمِينَ الرَّحْمَٰنِ الرَّحِيمِ "
    "مَالِكِ يَوْمِ الدِّينِ إِيَّاكَ نَعْبُدُ وَإِيَّاكَ نَسْتَعِينُ اهْدِنَا الصِّرَاطَ الْمُسْتَقِيمَ",
    "ذَهَبَ الطَّالِبُ إِلَى الْمَدْرَسَةِ صَبَاحاً، وَقَرَأَ كِتَاباً جَدِيداً عَنْ تَارِيخِ الْعَرَبِ، "
    "ثُمَّ كَتَبَ مَقَالَةً قَصِيرَةً عَنْ أَهَمِّيَّةِ الْعِلْمِ فِي حَيَاةِ الْإِنْسَانِ.",
]


def windows(words, rng, n, lo, hi):
    out = []
    for _ in range(n):
        k = rng.randint(lo, min(hi, len(words)))
        start = rng.randint(0, len(words) - k)
        out.append(" ".join(words[start:start + k]))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=50, help="docs per class/method")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--threshold", type=float, default=0.7)
    ap.add_argument("--clean-dir", type=Path, default=None,
                    help="extra folder of clean Arabic .txt files")
    a = ap.parse_args()
    rng = random.Random(a.seed)

    clean_src = (ROOT / "samples" / "1_clean.txt").read_text(encoding="utf-8").split()
    extra = []
    if a.clean_dir:
        for f in sorted(a.clean_dir.glob("*.txt")):
            extra.append(f.read_text(encoding="utf-8"))
    words = clean_src * 20  # long enough for whitespace/kashida covers

    clean_docs = {
        "plain":     windows(clean_src, rng, a.trials, 20, len(clean_src)),
        "bom":       ["﻿" + t for t in windows(clean_src, rng, a.trials, 20, len(clean_src))],
        "rtl_marks": [t.replace(" ", " ‏", 2) for t in windows(clean_src, rng, a.trials, 20, len(clean_src))],
        "kashida":   [t.replace("لم", "لـم", 2) for t in windows(clean_src, rng, a.trials, 20, len(clean_src))],
        "vocalised": VOCALISED,
        "extra":     extra,
    }

    def secret():
        return "".join(rng.choice(string.ascii_letters + " ") for _ in range(rng.randint(4, 60)))

    rows = []
    print(f"threshold={a.threshold}  trials={a.trials}  seed={a.seed}\n")
    print(f"{'set':<22}{'n':>5}{'flagged':>9}{'rate':>9}{'mean score':>12}")
    fp_total = n_clean = 0
    for name, docs in clean_docs.items():
        if not docs:
            continue
        scores = [run_analysis(d)["score"] for d in docs]
        flagged = sum(s >= a.threshold for s in scores)
        fp_total += flagged; n_clean += len(docs)
        print(f"{'clean/' + name:<22}{len(docs):>5}{flagged:>9}{flagged/len(docs):>9.1%}"
              f"{sum(scores)/len(scores):>12.3f}")

    tp_total = n_stego = 0
    for method in METHODS:
        scores = []
        for _ in range(a.trials):
            cover = " ".join(windows(words, rng, 1, 1000, 1600)[0].split())
            stego, _, _ = encrypt_and_embed(secret(), cover, "benchmark-pw-123", method)
            scores.append(run_analysis(stego)["score"])
        hit = sum(s >= a.threshold for s in scores)
        tp_total += hit; n_stego += len(scores)
        print(f"{'stego/' + method:<22}{len(scores):>5}{hit:>9}{hit/len(scores):>9.1%}"
              f"{sum(scores)/len(scores):>12.3f}")

    tpr, fpr = tp_total / n_stego, fp_total / n_clean
    prec = tp_total / (tp_total + fp_total) if tp_total + fp_total else 0
    f1 = 2 * prec * tpr / (prec + tpr) if prec + tpr else 0
    print(f"\nTPR (recall) {tpr:.3f}   FPR {fpr:.3f}   precision {prec:.3f}   F1 {f1:.3f}")


if __name__ == "__main__":
    main()
