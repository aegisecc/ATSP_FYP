#!/usr/bin/env python3
"""
Browser end-to-end check of the main UI flows (Playwright + Chromium).

    pip install playwright && python -m playwright install chromium
    python scripts/e2e_ui.py [--headed]

Starts its own server on a free port with a throwaway data directory.
"""
import argparse
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app.totp import get_totp  # noqa: E402

XSS_NAME = '\'"><img src=x onerror="window.__xss=1">'
results = []


def check(name, cond, extra=""):
    results.append((name, bool(cond)))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}{(' — ' + extra) if extra and not cond else ''}")


def api(base, method, path, body=None, token=None, raw=None, ctype="application/json"):
    h = {"Content-Type": ctype}
    if token: h["Authorization"] = "Bearer " + token
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(base + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read(), r.headers.get("Content-Type", "")
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers.get("Content-Type", "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--headed", action="store_true")
    args = ap.parse_args()
    from playwright.sync_api import sync_playwright

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    data = tempfile.mkdtemp(prefix="atsp_e2e_")
    env = {**os.environ, "ATSP_DATA_HOME": data, "ATSP_REPORTS_DIR": data + "/reports",
           "ATSP_MODELS_DIR": data + "/models", "NO_BROWSER": "1", "PYTHONIOENCODING": "utf-8"}
    proc = subprocess.Popen([sys.executable, str(ROOT / "run.py"), "--port", str(port)],
                            cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(50):
            try: urllib.request.urlopen(base + "/health", timeout=1); break
            except Exception: time.sleep(0.2)

        # No built-in demo account any more: register a throwaway user first.
        E2E_EMAIL, E2E_PASS = "e2e@example.com", "e2e-password-123"
        urllib.request.urlopen(urllib.request.Request(
            base + "/api/auth/register", method="POST",
            headers={"Content-Type": "application/json"},
            data=json.dumps({"email": E2E_EMAIL, "password": E2E_PASS, "name": "E2E Analyst"}).encode()),
            timeout=10)

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=not args.headed)
            page = browser.new_page()
            js_errors, dialogs = [], []
            page.on("pageerror", lambda e: js_errors.append(str(e)))
            dialog_answers = []
            def on_dialog(d):
                dialogs.append(d.message)
                d.accept(dialog_answers.pop(0) if dialog_answers else "")
            page.on("dialog", on_dialog)

            print("auth")
            page.goto(base + "/")
            page.fill("#inp-email", E2E_EMAIL); page.fill("#inp-pass", "wrong-password")
            page.click("#auth-btn")
            page.wait_for_selector("#auth-err:not(.hidden)", timeout=5000)
            check("wrong password shows an error", "Invalid" in page.inner_text("#auth-err"))
            page.fill("#inp-pass", E2E_PASS); page.click("#auth-btn")
            page.wait_for_selector("#app-shell", state="visible", timeout=5000)
            check("login reaches the app", page.is_visible("#app-shell"))
            token = page.evaluate("JSON.parse(localStorage.getItem('atsp_session')).token")

            print("analyze")
            page.evaluate("navigate('analyze')")
            page.fill("#analyze-text", (ROOT / "samples/3_zwj_hidden.txt").read_text(encoding="utf-8"))
            page.click("#analyze-btn")
            page.wait_for_function("document.getElementById('gauge-label').textContent.includes('RISK')", timeout=15000)
            check("ZWJ sample shows CRITICAL", "CRITICAL" in page.inner_text("#gauge-label"),
                  page.inner_text("#gauge-label"))
            page.fill("#analyze-text", (ROOT / "samples/1_clean.txt").read_text(encoding="utf-8"))
            page.click("#analyze-btn")
            page.wait_for_function("document.getElementById('gauge-label').textContent.includes('CLEAN')", timeout=15000)
            check("clean sample shows CLEAN", "CLEAN" in page.inner_text("#gauge-label"))

            print("reports")
            _, hist, _ = api(base, "GET", "/api/history", token=token)
            aid = json.loads(hist)["items"][-1]["id"]
            rp = browser.new_page(); rp.goto(f"{base}/api/report/{aid}?token={token}")
            check("HTML report renders", "FORENSIC REPORT" in rp.inner_text("body")); rp.close()
            code, pdf, ct = api(base, "GET", f"/api/report/{aid}/pdf?token={token}")
            check("PDF report downloads", code == 200 and pdf[:4] == b"%PDF", f"{code} {ct}")

            print("encrypt / decrypt")
            cover = " ".join([(ROOT / "samples/1_clean.txt").read_text(encoding="utf-8").strip()] * 3)
            page.evaluate("navigate('encrypt')")
            page.fill("#enc-cover", cover); page.fill("#enc-secret", "meet at dawn")
            page.fill("#enc-pw", "demo_password_123")
            page.click("#meth-kashida"); page.click("button[onclick='doEncrypt()']")
            page.wait_for_selector("#enc-result:not(.hidden)", timeout=10000)
            stego = page.input_value("#enc-output") if page.eval_on_selector(
                "#enc-output", "e => 'value' in e") else page.inner_text("#enc-output")
            check("kashida encrypt produces stego text", "ـ" in stego)
            page.evaluate("navigate('decrypt')")
            page.fill("#dec-stego", stego); page.fill("#dec-pw", "demo_password_123")
            page.click("button[onclick='doDecrypt()']")
            page.wait_for_selector("#dec-result:not(.hidden)", timeout=10000)
            check("decrypt recovers the secret", "meet at dawn" in page.inner_text("#dec-output"))
            page.evaluate("navigate('encrypt')")
            page.fill("#enc-cover", "نص قصير جدا"); page.fill("#enc-secret", "x" * 40)
            page.click("#meth-whitespace"); page.click("button[onclick='doEncrypt()']")
            page.wait_for_selector("#enc-err:not(.hidden)", timeout=5000)
            check("too-short cover shows capacity error", "too short" in page.inner_text("#enc-err"))

            print("cases (stored XSS)")
            page.evaluate("navigate('cases')")
            dialog_answers.append(XSS_NAME)
            page.click("text=+ New Case")
            page.wait_for_selector("#cases-list .card", timeout=5000)
            page.wait_for_timeout(500)
            page.click("#cases-list .card")
            page.wait_for_selector("#case-detail:not(.hidden)", timeout=5000)
            page.wait_for_timeout(500)
            check("malicious case name does not execute", not page.evaluate("window.__xss === 1"))
            check("case name shown literally", "onerror" in page.inner_text("#cases-list"))

            print("2FA")
            page.evaluate("navigate('settings')")
            page.click("#btn-2fa-setup")
            page.wait_for_selector("[id='2fa-qr-wrap']:not(.hidden)", timeout=5000)
            secret = page.inner_text("[id='2fa-secret']").strip()
            check("QR code image generated", page.get_attribute("[id='2fa-qr-img']", "src").startswith("data:image/png"))
            page.fill("[id='2fa-verify-code']", get_totp(secret))
            page.click("[id='2fa-qr-wrap'] button")
            try:
                page.wait_for_function("document.getElementById('2fa-status').textContent.includes('Enabled')", timeout=5000)
                check("2FA enables", True)
            except Exception:
                check("2FA enables", False, f"dialogs={dialogs[-2:]} js={js_errors[-2:]}")
                raise
            page.evaluate("doLogout()")
            page.fill("#inp-email", E2E_EMAIL); page.fill("#inp-pass", E2E_PASS)
            dialog_answers.append("000000")
            page.click("#auth-btn")
            page.wait_for_selector("#auth-err:not(.hidden)", timeout=5000)
            check("wrong 2FA code is rejected", "Invalid" in page.inner_text("#auth-err")
                  and not page.is_visible("#app-shell"))
            dialog_answers.append(get_totp(secret))
            page.click("#auth-btn")
            page.wait_for_selector("#app-shell", state="visible", timeout=5000)
            check("correct 2FA code logs in", page.is_visible("#app-shell"))

            print("OCR")
            from PIL import Image, ImageDraw, ImageFont
            img = Image.new("RGB", (900, 120), "white")
            try: font = ImageFont.truetype("arial.ttf", 48)
            except OSError: font = ImageFont.load_default()
            ImageDraw.Draw(img).text((20, 30), "Hidden message test 2026", fill="black", font=font)
            buf = io.BytesIO(); img.save(buf, "PNG")
            code, body, _ = api(base, "POST", "/api/ocr", token=json.loads(
                page.evaluate("localStorage.getItem('atsp_session')"))["token"],
                raw=buf.getvalue(), ctype="image/png")
            text = json.loads(body).get("text", json.loads(body).get("error", ""))
            check("OCR extracts text from an image", code == 200 and "Hidden" in text, text)

            check("no uncaught JS errors", not js_errors, "; ".join(js_errors[:3]))
            browser.close()
    finally:
        proc.terminate()
        try: proc.wait(10)
        except Exception: proc.kill()

    failed = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
