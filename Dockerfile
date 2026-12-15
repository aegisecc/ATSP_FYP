# ATSP v3 — Dockerfile
# Build:  docker build -t atsp .
# Run:    docker run -p 7890:7890 -v atsp_data:/root/.atsp atsp

FROM python:3.12-slim

# System deps for OCR (optional — app works without it)
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr tesseract-ocr-ara \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements first for layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy app
COPY . .

# Data directory — mount a volume here for persistence
RUN mkdir -p /root/.atsp/backups

# Expose port (override with PORT env var)
EXPOSE 7890

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python3 -c "import os,urllib.request; urllib.request.urlopen('http://localhost:%s/health' % os.environ.get('PORT','7890'))"

# Run
ENV HOST=0.0.0.0
ENV PORT=7890
ENV NO_BROWSER=1
# Hosted behind Railway/Render/Fly proxies: take the client IP from X-Forwarded-For
ENV ATSP_TRUST_PROXY=1

CMD ["python3", "run.py"]
