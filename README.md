# ATSP — Arabic Text Steganography Platform
A forensic-grade web platform for detecting and curating hidden data embedded in Arabic-script text. Built to address a critical gap confirmed by 34 cybersecurity practitioners: existing steganography detection tools score just 2.71/5 in effectiveness on Arabic content, and no published system handles more than two Arabic steganographic channels at once.
### Core Capabilities
 * **8 Parallel Detection Engines:** Normalized against Modern Standard Arabic corpus baselines, combined into a single weighted threat score (0–1) with five verdict tiers (CLEAN \rightarrow CRITICAL).
 * **Military-Grade Encryption:** AES-256-GCM encryption paired with 4 Arabic-native embedding methods.
 * **Forensic-Grade Reporting:** Generates comprehensive PDF/HTML forensic reports with per-engine breakdowns and anomaly-level details.
 * **AI & Machine Learning:** Includes a GradientBoosting classifier trainable on custom labeled corpora and local rule-based or Anthropic API forensic commentary.
## 🚀 Quick Start
```bash
# Install critical dependencies
pip install cryptography

# Run the platform
python3 run.py

```
 * **Local URL:** http://127.0.0.1:7890
 * **Demo Credentials:** test@atsp.ai / password123
## 🛠️ Tech Stack & Architecture
 * **Backend:** Python 3.12 Standard Library HTTP Server (Pure Python, no heavy external web frameworks)
 * **Database:** SQLite (WAL mode)
 * **Frontend:** Vanilla JS / Chart.js (Zero-dependency UI)
 * **ML Core:** scikit-learn / numpy
 * **Cryptography:** cryptography (PyCA)
 * **Document Engine:** reportlab
## 📊 Feature Breakdown
### 1. The 8 Detection Engines
 1. **Zero-Width Scanner** (ZWJ/ZWNJ anomalies)
 2. **Kashida Detector** (Extraneous elongation kashidas)
 3. **Diacritics Analyzer** (Irregular harakat placement/frequency)
 4. **Unicode Variant Scanner** (Lookalike or hidden variant characters)
 5. **Statistical Entropy** (Structural randomness variations)
 6. **Homoglyph Scanner** (Cross-script visual impersonation)
 7. **Whitespace Encoding** (Irregular word gap configurations)
 8. **Script Mixing** (Interspersed non-Arabic characters)
### 2. Supported Embedding Methods
*(Sample Password: demo_password_123)*
 * **ZWJ/ZWNJ** — Works invisibly across any Arabic text.
 * **Kashida** — Requires a minimum baseline of 500+ Arabic letters.
 * **Diacritics** — Requires a minimum baseline of 500+ Arabic letters.
 * **Whitespace** — Requires a minimum baseline of 500+ word gaps.
### 3. Advanced Features
 * **Case Collaboration:** Real-time multi-user updates via Server-Sent Events (SSE).
 * **Robust Security:** 2FA authentication and automated email alerts.
 * **Batch Analytics:** Text comparison modules alongside heavy-duty batch processing capabilities.
## 📦 Deployment Options
### LAN Sharing
```bash
python3 run.py --host 0.0.0.0
# Share your local IP: http://192.168.x.x:7890

```
### Docker
```bash
docker build -t atsp .
docker run -p 7890:7890 -v atsp_data:/root/.atsp atsp

```
### ngrok (Instant Public Share)
```bash
python3 run.py --host 0.0.0.0 --port 7890
ngrok http 7890

```
### Railway (Permanent Hosting)
 1. Push your repository to GitHub.
 2. Go to **railway.app** \rightarrow **New Project** \rightarrow **Deploy from GitHub**.
 3. Add a persistent **Volume** mounted at /root/.atsp.
### Render
 1. Push your repository to GitHub.
 2. Go to **render.com** \rightarrow **New Web Service**.
 3. Connect your repo (Render parses your render.yaml automatically).
### Fly.io
```bash
fly auth login
fly launch
fly volumes create atsp_data --size 1
fly deploy

```
## 📱 Progressive Web App (PWA) Installation
ATSP behaves like a native application on mobile and desktop platforms:
| Device | Installation Method |
|---|---|
| **Android** | Chrome \rightarrow Tap ⋮ \rightarrow **Add to Home Screen** |
| **iPhone (iOS)** | Safari \rightarrow Tap **Share** \rightarrow **Add to Home Screen** |
| **Desktop** | Chrome/Edge \rightarrow Click the **Install Icon** in the address bar |
## 📋 Complete Dependency Reference
```bash
# Full Python package stack
pip install cryptography reportlab scikit-learn numpy Pillow pytesseract qrcode

# System dependencies for Arabic OCR
sudo apt update
sudo apt install tesseract-ocr tesseract-ocr-ara

```
### Data & Storage Blueprint
 * **Database Target:** ~/.atsp/atsp.db
 * **Automated Backups:** ~/.atsp/backups/ *(Retains rolling cycle of last 14 backups)*
 * **Application Logs:** atsp_app/logs/atsp.log
## 🏆 Performance & Validation Results
 * **Precision:** 100% pass rate across 32 rigorous black-box test cases; zero false positives recorded on clean Modern Standard Arabic prose.
 * **UX/Usability:** Achieved a mean System Usability Scale (SUS) score of **79.5 (Good–Excellent)**, placing it 11.5 points above the global cybersecurity software average.
