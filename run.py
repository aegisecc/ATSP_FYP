#!/usr/bin/env python3
"""
ATSP v3 — Arabic Text Steganography Platform
============================================
Local:      python3 run.py
Production: python3 run.py --host 0.0.0.0 --port 8080
Docker:     PORT=8080 python3 run.py

Data: ~/.atsp/atsp.db   (persists across restarts)
"""
import sys, os, time, signal, threading, argparse
from pathlib import Path

BASE_DIR = Path(__file__).parent
sys.path.insert(0, str(BASE_DIR))


def parse_args():
    p = argparse.ArgumentParser(description="ATSP Server")
    p.add_argument("--host",  default=os.environ.get("HOST","127.0.0.1"))
    p.add_argument("--port",  type=int, default=int(os.environ.get("PORT",7890)))
    p.add_argument("--debug", action="store_true",
                   default=os.environ.get("DEBUG","").lower() in ("1","true"))
    p.add_argument("--no-browser", action="store_true",
                   default=os.environ.get("NO_BROWSER","").lower() in ("1","true"))
    return p.parse_args()


def check_deps():
    missing = []
    try:    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except: missing.append("cryptography")
    if missing:
        print(f"[ATSP] Install missing deps:  pip install {' '.join(missing)}")
        sys.exit(1)


def print_banner(host, port, data_home):
    is_public = host != "127.0.0.1"
    url = f"http://{host}:{port}"
    print("""
 ╔══════════════════════════════════════════════════════════════╗
 ║  ATSP v3.1 — Arabic Text Steganography Platform              ║
 ║  8 Detection Engines  ·  4 Embedding Methods                 ║
 ║  AES-256-GCM Crypto   ·  AI Forensics  ·  PWA               ║
 ╚══════════════════════════════════════════════════════════════╝""")
    print(f"\n  URL       →  {url}")
    print(f"  Data      →  {data_home}")
    if is_public:
        print(f"  Mode      →  PUBLIC (accessible from network)")
        print(f"  Share     →  Send the URL above to anyone on the same network")
        print(f"              or expose via ngrok / Railway / Render for internet access")
    else:
        print(f"  Mode      →  LOCAL  (localhost only)")
    print()


def main():
    args    = parse_args()
    HOST    = args.host
    PORT    = args.port
    PUBLIC  = HOST != "127.0.0.1"

    check_deps()

    from app.database import (init_db, migrate_db, backup_db,
                               check_integrity, cleanup_expired_sessions,
                               DB_PATH, DATA_HOME)
    from app.logger_setup import setup_logging

    print_banner(HOST, PORT, DATA_HOME)
    is_new = not Path(DB_PATH).exists()

    init_db()
    migrate_db()

    if not is_new:
        bk = backup_db()
        if bk: print(f"  Backup    →  {bk.name}")

    cleaned = cleanup_expired_sessions()
    if cleaned: print(f"  Sessions  →  {cleaned} expired cleaned")

    health = check_integrity()
    c      = health.get("counts", {})
    status = "✓ OK" if health["ok"] else f"✗ {health.get('integrity','?')}"
    print(f"  DB        →  {status} | {health.get('db_size_mb',0)} MB | "
          f"{c.get('users',0)} users · {c.get('analyses',0)} analyses")

    level = "DEBUG" if args.debug else "INFO"
    log   = setup_logging(DB_PATH, level=level)
    log.info("ATSP v3 starting — host=%s port=%d debug=%s", HOST, PORT, args.debug)

    # Seed demo account (only if no users exist). A well-known password on an
    # internet-facing instance is an open door, so public binds need an
    # explicit ATSP_SEED_DEMO=1; ATSP_SEED_DEMO=0 disables it locally too.
    seed_env = os.environ.get("ATSP_SEED_DEMO", "").lower()
    seed_demo = seed_env in ("1", "true", "yes") or (not PUBLIC and seed_env not in ("0", "false", "no"))
    if c.get("users", 0) == 0 and seed_demo:
        from app.auth import register
        try:
            ok, msg, _ = register("test@atsp.ai", "password123", "Demo Analyst")
            if ok: print(f"  Demo      →  test@atsp.ai / password123")
        except Exception: pass

    from app.server import start_server
    server = start_server(HOST, PORT)

    url = f"http://{HOST}:{PORT}"
    print(f"\n  Ready     →  {url}")
    if not PUBLIC:
        print(f"  Install   →  Open {url} in your browser, then install as an app")
    print(f"\n  Press Ctrl+C to stop\n")

    if not args.no_browser and not PUBLIC:
        threading.Thread(
            target=lambda: (time.sleep(1.2), __import__("webbrowser").open(url)),
            daemon=True
        ).start()

    def shutdown(sig, frame):
        print("\n\n[ATSP] Shutting down…")
        log.info("ATSP v3 shutdown")
        bk = backup_db()
        if bk: print(f"[ATSP] Final backup: {bk.name}")
        server.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGINT,  shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    try:    server.serve_forever()
    except KeyboardInterrupt: shutdown(None, None)


if __name__ == "__main__":
    main()
