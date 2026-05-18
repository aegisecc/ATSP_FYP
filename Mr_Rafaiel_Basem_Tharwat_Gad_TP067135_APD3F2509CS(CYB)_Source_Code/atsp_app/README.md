# ATSP v3 — Arabic Text Steganography Platform

8 detection engines · AES-256-GCM · 4 embedding methods · AI forensics · PDF reports · PWA

## Quick Start

```bash
pip install cryptography
python3 run.py
```
Opens at http://127.0.0.1:7890 · Demo: test@atsp.ai / password123

## Deployment Options

### ngrok (instant share)
```bash
python3 run.py --host 0.0.0.0 --port 7890
ngrok http 7890   # gives you a public https:// URL
```

### Railway (free, permanent)
1. Push to GitHub
2. railway.app → New Project → from GitHub
3. Add Volume mounted at /root/.atsp
4. Done — get https://your-app.railway.app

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
```

## Data Location
- Database:  ~/.atsp/atsp.db
- Backups:   ~/.atsp/backups/ (auto, keeps 14)
- Logs:      atsp_app/logs/atsp.log

## Embedding Methods (sample password: demo_password_123)
- ZWJ/ZWNJ  — any Arabic text
- Kashida   — 500+ Arabic letters
- Diacritics — 500+ Arabic letters
- Whitespace — 500+ word gaps
