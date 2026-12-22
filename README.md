# ATSP v3.1 — Arabic Text Steganography Platform

[![Tests](https://github.com/aegisecc/ATSP_FYP/actions/workflows/deploy.yml/badge.svg)](https://github.com/aegisecc/ATSP_FYP/actions/workflows/deploy.yml) [![Live demo](https://img.shields.io/badge/live_demo-online-00ccff)](https://atsp-production.up.railway.app)

8 detection engines · AES-256-GCM · 4 embedding methods · AI forensics · PDF reports · PWA

![ATSP detection analyzer flagging hidden zero-width characters](docs/screenshots/analyze.png)

**Live demo:** https://atsp-production.up.railway.app (register an account to try it)

A forensic-grade web platform for detecting and curating hidden data embedded in Arabic-script text. Built to address a critical gap confirmed by 34 cybersecurity practitioners: existing steganography detection tools score just 2.71/5 in effectiveness on Arabic content, and no published system handles more than two Arabic steganographic channels at once.

## Tech stack
 * **Backend:** Python 3.12 Standard Library HTTP Server (Pure Python, no heavy external web frameworks)
 * **Database:** SQLite (WAL mode)
 * **Frontend:** Vanilla JS / Chart.js (Zero-dependency UI)
 * **ML Core:** scikit-learn / numpy
 * **Cryptography:** cryptography (PyCA)
 * **Document Engine:** reportlab

## Quick Start

```bash
pip install cryptography
python3 run.py
```
Opens at http://127.0.0.1:7890. Register an account; the first one (or the one matching `ATSP_ADMIN_EMAIL`) becomes admin.

## Deployment Options

### ngrok (instant share)
```bash
python3 run.py --host 0.0.0.0 --port 7890
ngrok http 7890   # gives you a public https:// URL
```

### Railway (how the live demo runs)
1. railway.com → New Project → Deploy from GitHub repo. Railway builds the `Dockerfile` automatically.
2. Add a volume mounted at `/data` and set `ATSP_DATA_HOME=/data`.
3. Set `HOST=0.0.0.0`, `NO_BROWSER=1`, `ATSP_TRUST_PROXY=1` and `ATSP_ADMIN_EMAIL=<your email>`.
4. In the service settings, set the health check path to `/health`.

Every push to `main` then redeploys automatically, after the GitHub Actions tests pass (Railway's "Wait for CI" setting).

### Render (free tier)
1. Push to GitHub → render.com → New Web Service → renders render.yaml

### Fly.io
```bash
fly auth login && fly launch && fly volumes create atsp_data --size 1 && fly deploy
```

### Docker
```bash
docker build -t atsp . && docker run -p 7890:7890 -v atsp_data:/root/.atsp atsp
```

### LAN sharing
```bash
python3 run.py --host 0.0.0.0
# Share your IP: http://192.168.x.x:7890
```

## Install as App (PWA)

| Device | How |
|--------|-----|
| Android | Chrome → ⋮ → Add to Home Screen |
| iPhone | Safari → Share → Add to Home Screen |
| Desktop | Chrome/Edge → install icon in address bar |

## Full Dependencies
```bash
pip install cryptography reportlab scikit-learn numpy Pillow pytesseract qrcode
# Arabic OCR: sudo apt install tesseract-ocr tesseract-ocr-ara
# Windows: winget install UB-Mannheim.TesseractOCR, then put ara.traineddata (tessdata_fast) in a
#          folder with eng/osd and point TESSDATA_PREFIX at it (auto-detects the install path)
```

## Data Location
- Database:  ~/.atsp/atsp.db
- Backups:   ~/.atsp/backups/ (auto, keeps 14)
- Logs:      atsp_app/logs/atsp.log

## Embedding Methods (sample password: demo_password_123)
Each payload carries 52 bytes of overhead (8 header + 16 salt + 12 nonce + 16 GCM tag), so even a
1-char secret needs 424 carrier slots (8 per byte). If the cover is too small for the chosen method
the encrypt call now fails with the exact numbers instead of silently switching to ZWJ.

| Method | One bit per | Rough cover needed for a 20-char secret |
|---|---|---|
| ZWJ/ZWNJ | invisible char (spread over words) | any Arabic text |
| Kashida | Arabic letter | ~580 Arabic letters |
| Diacritics | Arabic letter | ~580 Arabic letters |
| Whitespace | word gap | ~580 word gaps |

`app.crypto_module.capacity(cover, method)` returns the max secret size in bytes.

## How detection works
Eight engines each return a 0–1 score; they are fused with a **noisy-OR**
(`1 − Π(1 − reliabilityᵢ · scoreᵢ)`), so one confident engine is enough for a HIGH
verdict while weak heuristics (entropy, script mixing) cannot push clean text past LOW.

The kashida and diacritics engines check **Arabic orthographic rules** that a
bit-embedding cannot respect, instead of comparing raw frequencies with a fixed corpus:

- *Kashida* — a tatweel can only stretch a join between two connecting letters; one after
  a non-joining letter (ا د ذ ر ز و ة ى ء), at a word end, or after punctuation is injected.
- *Diacritics* — no Arabic word starts with sukun; two adjacent letters inside a word
  never both carry sukun; bare alef never carries sukun; marks never sit on punctuation.
  Unvocalised and correctly vocalised texts (e.g. Al-Fatiha) both score 0.

## Testing & evaluation
```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q                 # 43 tests: detection, crypto, security regressions
python scripts/e2e_ui.py           # 17 browser checks (needs: pip install playwright && python -m playwright install chromium)
python scripts/evaluate.py          # detection benchmark (TPR / FPR / F1 per method)
```
Benchmark at threshold 0.7 (HIGH), 50 docs per set, seed 7:

| Set | Flagged |
|---|---|
| clean: unvocalised / +BOM / +RTL marks / +legit kashida / vocalised | 0 / 0 / 0 / 0 / 0 |
| stego: ZWJ / kashida / diacritics / whitespace | 100% each |

Caveat for the report: the clean corpus is one MSA source plus two vocalised texts,
and the stego set uses ATSP's own embedders. Add clean texts from other genres with
`--clean-dir` before quoting a false-positive rate.

## Configuration (environment variables)
| Variable | Default | Purpose |
|---|---|---|
| `HOST`, `PORT` | `127.0.0.1`, `7890` | bind address |
| `ATSP_DATA_HOME` | `~/.atsp` | database + backups directory |
| `ATSP_ADMIN_EMAIL` | unset (first user becomes admin) | only this email can become admin; set it on any public deployment |
| `ATSP_TRUST_PROXY` | off (on in Dockerfile) | take client IP from `X-Forwarded-For` (only behind a reverse proxy) |
| `ATSP_REPORTS_DIR`, `ATSP_MODELS_DIR` | under the app folder | generated reports / ML models |

## Security model
- Passwords: PBKDF2-SHA256 (480k iterations). Sessions: random 256-bit bearer tokens, 72 h.
- 2FA (TOTP): a correct password only yields a 5-minute, single-use challenge (5 tries);
  the session is issued after the code is verified. Re-running setup on an enabled
  account is refused.
- Access control: analyses and reports are visible to their owner, admins, or — once the
  owner shares them into a case — case collaborators. System logs are per-user for
  analysts; backups are admin-only. The first registered (non-demo) user is admin.
- Request bodies are capped (2 MB JSON, 10 MB OCR); login / register / 2FA are limited to
  20 requests per minute per IP.
- Reports escape all user- and LLM-supplied text.

## Android app (standalone, no PC needed)
`android/` packages the Python backend *inside* an APK with [Chaquopy](https://chaquo.com/chaquopy/)
and shows the UI in a WebView: the server runs in the app process on `127.0.0.1:7890`, and
data lives in the app's private storage.

```bash
cd android
./gradlew :app:assembleDebug        # → app/build/outputs/apk/debug/app-debug.apk (~45 MB)
# MIUI/HyperOS blocks `adb install`; push + pm install works (tap Allow on the phone):
adb push app/build/outputs/apk/debug/app-debug.apk /data/local/tmp/atsp.apk
adb shell pm install -r /data/local/tmp/atsp.apk
```
`../app` and `../static` are copied into the build on every run, so there is one source of
truth. Extras over the web version: **Share → ATSP** from any app drops text into the analyzer;
PDF reports and data exports save to Downloads. OCR is not available on the phone (no
Tesseract binary). Needs JDK 17+, the Android SDK (API 37) and a host Python 3.13 for Chaquopy.

## User study & validation (dissertation)
 * **Precision:** 100% pass rate across 32 rigorous black-box test cases; zero false positives recorded on clean Modern Standard Arabic prose.
 * **UX/Usability:** Achieved a mean System Usability Scale (SUS) score of **79.5 (Good–Excellent)**, placing it 11.5 points above the global cybersecurity software average.

*Black-box and SUS figures come from the dissertation evaluation. The automated benchmark above has its own caveat.*
