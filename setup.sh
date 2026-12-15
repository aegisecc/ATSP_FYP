#!/bin/bash
# ATSP v3 — One-command setup script
# Usage: bash setup.sh
set -e

echo ""
echo "╔═══════════════════════════════════════════╗"
echo "║  ATSP v3 — Setup                          ║"
echo "╚═══════════════════════════════════════════╝"
echo ""

# Check Python
if ! command -v python3 &>/dev/null; then
    echo "✗ Python 3.10+ required. Install from https://python.org"
    exit 1
fi

PY=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo "  Python $PY found"

# Install deps
echo "  Installing dependencies..."
pip3 install -q cryptography

# Optional deps
echo "  Installing optional dependencies (PDF, ML, OCR, 2FA)..."
pip3 install -q reportlab scikit-learn numpy Pillow qrcode 2>/dev/null && echo "  ✓ Optional deps installed" || echo "  ⚠ Some optional deps skipped (app still works)"

# Tesseract OCR (Linux only)
if command -v apt-get &>/dev/null; then
    echo "  Installing Arabic OCR (Tesseract)..."
    sudo apt-get install -q -y tesseract-ocr tesseract-ocr-ara 2>/dev/null && echo "  ✓ Tesseract installed" || echo "  ⚠ Tesseract skipped"
fi

echo ""
echo "  ✓ Setup complete!"
echo ""
echo "  Start the app:"
echo "    python3 run.py"
echo ""
echo "  Share with others (public URL):"
echo "    python3 run.py --host 0.0.0.0 --port 7890"
echo "    ngrok http 7890"
echo ""
