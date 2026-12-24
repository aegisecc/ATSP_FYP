"""
ATSP — Extended modules: Email Alerts, OCR, Threat Intel,
       Real-time Collaboration (SSE), PDF Export, Text Comparison
"""
# ══════════════════════════════════════════════════════════════
#  EMAIL ALERTS
# ══════════════════════════════════════════════════════════════
import ipaddress
import os
import smtplib
import socket
import ssl
import json
import threading
import datetime
import uuid
import io
import re
import hashlib
import queue
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Dict, List, Optional, Any
from pathlib import Path
from html import escape as _html_escape
from app.database import _conn, _lock, now_iso, get_user_by_id


def _xe(v) -> str:
    """Escape text for reportlab Paragraph mini-markup (user/LLM-controlled)."""
    return _html_escape(str(v if v is not None else ""), quote=False)
from app.logger_setup import get_logger

log = get_logger("atsp.alerts")

def _init_alert_tables():
    conn = _conn()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS alert_settings (
        user_id     TEXT PRIMARY KEY,
        enabled     INTEGER DEFAULT 0,
        smtp_host   TEXT,
        smtp_port   INTEGER DEFAULT 587,
        smtp_user   TEXT,
        smtp_pass   TEXT,
        to_email    TEXT,
        threshold   REAL DEFAULT 0.7,
        updated_at  TEXT
    );
    CREATE TABLE IF NOT EXISTS alert_log (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id     TEXT,
        subject     TEXT,
        sent_to     TEXT,
        analysis_id TEXT,
        success     INTEGER DEFAULT 0,
        error       TEXT,
        created_at  TEXT NOT NULL
    );
    """)
    conn.commit()
    conn.close()

# _init_alert_tables()  # Table created by database.init_db()


SMTP_PORTS   = (25, 465, 587, 2525)
SMTP_TIMEOUT = 15
_EMAIL_RE    = re.compile(r"[^\s@<>,;]+@[^\s@<>,;]+\.[^\s@<>,;]+")


class _SafeSMTP(smtplib.SMTP):
    """SMTP client that, on a hosted server, only connects to public addresses.

    Users choose the host name. Without this check a hosted ATSP could be used to
    probe the provider's internal network. The checked address is the one that is
    connected to, so a DNS answer that changes in between does not help.
    """
    def _get_socket(self, host, port, timeout):
        hosted = os.environ.get("ATSP_TRUST_PROXY", "").lower() in ("1", "true", "yes")
        err = None
        for *_, addr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
            ip = ipaddress.ip_address(addr[0].split("%")[0])
            ip = getattr(ip, "ipv4_mapped", None) or ip
            if hosted and (not ip.is_global or ip.is_multicast):
                err = OSError("mail server address is not public")
                continue
            try:
                return socket.create_connection((str(ip), port), timeout)
            except OSError as e:
                err = e
        raise err or OSError("mail server not found")


def validate_alert_settings(b: dict) -> dict:
    """Checked copy of the submitted settings; raises ValueError with a user-facing message."""
    def text(k, limit):
        v = b.get(k) or ""
        if not isinstance(v, str) or len(v) > limit or any(ord(c) < 32 for c in v):
            raise ValueError(f"Invalid {k}.")
        return v.strip() if k != "smtp_pass" else v
    out = {k: text(k, 255) for k in ("smtp_host", "smtp_user", "to_email")}
    if out["to_email"] and not _EMAIL_RE.fullmatch(out["to_email"]):
        raise ValueError("Invalid alert email address.")
    out["smtp_pass"] = None if b.get("smtp_pass") is None else text("smtp_pass", 500)
    try:
        out["smtp_port"] = int(b.get("smtp_port", 587))
        out["threshold"] = float(b.get("threshold", 0.7))
    except (TypeError, ValueError, OverflowError):
        raise ValueError("Port and threshold must be numbers.") from None
    if out["smtp_port"] not in SMTP_PORTS:
        raise ValueError(f"SMTP port must be one of {', '.join(map(str, SMTP_PORTS))}.")
    if not 0 <= out["threshold"] <= 1:
        raise ValueError("Threshold must be between 0 and 1.")
    out["enabled"] = 1 if b.get("enabled") in (1, True) else 0
    return out


def save_alert_settings(user_id: str, settings: dict):
    # The UI receives the stored password masked as "***"; saving the form
    # back unchanged must not overwrite the real password with the mask.
    if settings.get("smtp_pass") in ("***", None):
        conn = _conn()
        row = conn.execute("SELECT smtp_pass FROM alert_settings WHERE user_id=?",
                           (user_id,)).fetchone()
        conn.close()
        settings = {**settings, "smtp_pass": row["smtp_pass"] if row else ""}
    with _lock:
        conn = _conn()
        conn.execute("""
            INSERT OR REPLACE INTO alert_settings
            (user_id,enabled,smtp_host,smtp_port,smtp_user,smtp_pass,to_email,threshold,updated_at)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, (user_id, int(settings.get("enabled",0)), settings.get("smtp_host",""),
              int(settings.get("smtp_port",587)), settings.get("smtp_user",""),
              settings.get("smtp_pass",""), settings.get("to_email",""),
              float(settings.get("threshold",0.7)), now_iso()))
        conn.commit()
        conn.close()


def get_alert_settings(user_id: str) -> Dict:
    conn = _conn()
    row  = conn.execute("SELECT * FROM alert_settings WHERE user_id=?", (user_id,)).fetchone()
    conn.close()
    if not row:
        return {"enabled": False, "threshold": 0.7}
    d = dict(row)
    d["smtp_pass"] = "***" if d.get("smtp_pass") else ""
    return d


def send_alert(user_id: str, analysis_result: dict, analysis_id: str):
    conn = _conn()
    row  = conn.execute("SELECT * FROM alert_settings WHERE user_id=? AND enabled=1", (user_id,)).fetchone()
    conn.close()
    if not row:
        return
    cfg = dict(row)
    if analysis_result.get("score",0) < cfg.get("threshold",0.7):
        return
    # Send in background
    threading.Thread(target=_send_email, args=(cfg, analysis_result, analysis_id, user_id), daemon=True).start()


def _send_email(cfg: dict, result: dict, aid: str, user_id: str):
    subject = f"[ATSP ALERT] {result.get('verdict','?')} RISK — Score {round(result.get('score',0)*100)}%"
    body = f"""
ATSP Forensic Alert
═══════════════════
Verdict:        {result.get('verdict','?')}
Threat Score:   {round(result.get('score',0)*100)}%
Anomalies:      {result.get('anomaly_count',0)}
Payloads Found: {len(result.get('payloads',[]))}
Analysis ID:    {aid}
Timestamp:      {now_iso()} UTC

Top Engines:
{chr(10).join(f'  {t.get("label",""): <28} {round(t.get("score",0)*100):>3}%' for t in (result.get('techniques',[])[:5]))}

View full report: http://127.0.0.1:7890/api/report/{aid}
"""
    try:
        msg = MIMEMultipart()
        msg["From"]    = cfg["smtp_user"]
        msg["To"]      = cfg["to_email"]
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain"))
        ctx = ssl.create_default_context()
        with _SafeSMTP(cfg["smtp_host"], int(cfg["smtp_port"]), timeout=SMTP_TIMEOUT) as s:
            s.ehlo(); s.starttls(context=ctx); s.ehlo()
            s.login(cfg["smtp_user"], cfg.get("smtp_pass",""))
            s.sendmail(cfg["smtp_user"], cfg["to_email"], msg.as_string())
        with _lock:
            conn = _conn()
            conn.execute("INSERT INTO alert_log (user_id,subject,sent_to,analysis_id,success,created_at) VALUES (?,?,?,?,?,?)",
                         (user_id, subject, cfg["to_email"], aid, 1, now_iso()))
            conn.commit(); conn.close()
        log.info("Alert sent to %s for analysis %s", cfg["to_email"], aid[:8], extra={"user_id": user_id})
    except Exception as e:
        with _lock:
            conn = _conn()
            conn.execute("INSERT INTO alert_log (user_id,subject,sent_to,analysis_id,success,error,created_at) VALUES (?,?,?,?,?,?,?)",
                         (user_id, subject, cfg.get("to_email",""), aid, 0, str(e), now_iso()))
            conn.commit(); conn.close()
        log.error("Alert send failed: %s", e, extra={"user_id": user_id})


def test_alert_email(user_id: str) -> tuple:
    conn = _conn()
    row  = conn.execute("SELECT * FROM alert_settings WHERE user_id=?", (user_id,)).fetchone()
    conn.close()
    if not row:
        return False, "No alert settings configured."
    cfg = dict(row)
    try:
        msg = MIMEText("ATSP alert test — your email alerts are working.", "plain")
        msg["From"] = cfg["smtp_user"]; msg["To"] = cfg["to_email"]; msg["Subject"] = "[ATSP] Test Alert"
        ctx = ssl.create_default_context()
        with _SafeSMTP(cfg["smtp_host"], int(cfg["smtp_port"]), timeout=SMTP_TIMEOUT) as s:
            s.ehlo(); s.starttls(context=ctx); s.ehlo()
            s.login(cfg["smtp_user"], cfg.get("smtp_pass",""))
            s.sendmail(cfg["smtp_user"], cfg["to_email"], msg.as_string())
        return True, f"Test email sent to {cfg['to_email']}"
    except smtplib.SMTPAuthenticationError:
        return False, "The mail server rejected the username or password."
    except Exception as e:
        # The raw error would tell the user which internal hosts and ports answer.
        log.warning("Alert test failed: %s", e, extra={"user_id": user_id})
        return False, "Could not send the test email. Check the host, port and address."


# ══════════════════════════════════════════════════════════════
#  OCR MODULE
# ══════════════════════════════════════════════════════════════
OCR_FORMATS    = ("PNG", "JPEG", "WEBP", "BMP", "TIFF", "GIF")
OCR_MAX_PIXELS = 40_000_000


def ocr_image(image_bytes: bytes) -> tuple:
    """
    Extract Arabic text from an image using Tesseract.
    Returns (success, text_or_error).
    """
    try:
        import os, shutil
        import pytesseract
        from PIL import Image
        if not shutil.which("tesseract"):
            # Windows installers don't add Tesseract to PATH by default.
            for cand in (os.environ.get("TESSERACT_CMD", ""),
                         r"C:\Program Files\Tesseract-OCR\tesseract.exe",
                         r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"):
                if cand and os.path.exists(cand):
                    pytesseract.pytesseract.tesseract_cmd = cand
                    break
        try:
            # Only common formats, and check the size before decoding: a small file
            # can claim to be a gigantic image and exhaust memory.
            img = Image.open(io.BytesIO(image_bytes), formats=OCR_FORMATS)
        except Exception:
            return False, "Unsupported image. Use PNG, JPEG, WebP, BMP, TIFF or GIF."
        if img.width * img.height > OCR_MAX_PIXELS:
            return False, "Image is too large. The limit is 40 megapixels."
        # Try Arabic first, then fallback to auto
        try:
            text = pytesseract.image_to_string(img, lang="ara+eng", config="--psm 3", timeout=60)
        except Exception:
            text = pytesseract.image_to_string(img, config="--psm 3", timeout=60)
        if not text.strip():
            return False, "No text detected in image. Ensure the image contains clear Arabic text."
        return True, text.strip()
    except ImportError:
        return False, "pytesseract not installed. Run: pip install pytesseract Pillow"
    except Exception as e:
        log.error("OCR failed: %s", e)
        return False, "OCR failed. Try a clearer or smaller image."


# ══════════════════════════════════════════════════════════════
#  THREAT INTELLIGENCE
# ══════════════════════════════════════════════════════════════
# Local IOC database — patterns associated with known Arabic stego tools/campaigns
_THREAT_PATTERNS = [
    {"id": "TTP-AR-001", "name": "HAMAS-STEGO-ZWJ", "type": "technique",
     "description": "ZWJ/ZWNJ encoding pattern used in Arabic social media posts for covert C2",
     "indicators": ["\u200d\u200c\u200d\u200d", "\u200c\u200d\u200c\u200d"],
     "severity": "CRITICAL", "source": "OSINT"},
    {"id": "TTP-AR-002", "name": "KASHIDA-BINARY-V1", "type": "technique",
     "description": "Kashida gap-encoding with gap=1 for bit 1, gap>2 for bit 0",
     "indicators": ["pattern:kashida_gap"], "severity": "HIGH", "source": "Academic"},
    {"id": "TTP-AR-003", "name": "UNICODE-EXFIL-PRESFORM", "type": "technique",
     "description": "Arabic Presentation Forms substitution for data exfiltration",
     "indicators": ["range:FB50-FDFF"], "severity": "HIGH", "source": "OSINT"},
    {"id": "TTP-AR-004", "name": "MULTILAYER-ARABIC", "type": "technique",
     "description": "Combined ZWJ + Kashida + diacritics multi-channel encoding",
     "indicators": ["combined:zw+kashida", "combined:zw+diac"],
     "severity": "CRITICAL", "source": "Research"},
    {"id": "IOC-001", "name": "STEGO-TOOL-ARABIC-HIDE", "type": "tool_signature",
     "description": "Output signature of 'Arabic Hide' steganography tool — distinct ZWS distribution",
     "indicators": ["signature:zws_uniform_dist"], "severity": "HIGH", "source": "MITRE"},
]


def check_threat_intel(analysis_result: dict) -> List[dict]:
    """Match analysis against threat intelligence patterns."""
    matches = []
    tech = analysis_result.get("techniques", [])
    by_id = {t["id"]: t for t in tech}

    # Check each pattern
    for pattern in _THREAT_PATTERNS:
        matched = False
        match_reasons = []

        for ind in pattern["indicators"]:
            if ind.startswith("pattern:"):
                spec = ind[8:]
                if spec == "kashida_gap" and by_id.get("kashida",{}).get("count",0) >= 8:
                    matched = True
                    match_reasons.append(f"Kashida gap-encoding pattern ({by_id['kashida']['count']} chars)")

            elif ind.startswith("range:"):
                rng = ind[6:]
                if rng == "FB50-FDFF" and by_id.get("uvars",{}).get("count",0) > 0:
                    matched = True
                    match_reasons.append("Arabic Presentation Forms detected")

            elif ind.startswith("combined:"):
                parts = ind[9:].split("+")
                if ("zw" in parts and by_id.get("zw",{}).get("count",0) > 0 and
                    "kashida" in parts and by_id.get("kashida",{}).get("count",0) > 0):
                    matched = True
                    match_reasons.append("Multi-channel ZWJ+Kashida encoding")
                if ("zw" in parts and by_id.get("zw",{}).get("count",0) > 0 and
                    "diac" in parts and by_id.get("diac",{}).get("count",0) > 0):
                    matched = True
                    match_reasons.append("Multi-channel ZWJ+Diacritics encoding")

            elif ind.startswith("signature:"):
                sig = ind[10:]
                if sig == "zws_uniform_dist":
                    # Check for suspiciously uniform ZWS spacing
                    zw = by_id.get("zw",{})
                    if zw.get("count",0) >= 4 and zw.get("count",0) % 8 == 0:
                        matched = True
                        match_reasons.append("ZWS count divisible by 8 — tool signature")

            else:
                # Direct string indicator
                anom = analysis_result.get("all_anomalies",[])
                for a in anom:
                    if ind in (a.get("char","") or ""):
                        matched = True
                        match_reasons.append(f"Direct indicator match at pos {a.get('pos',0)}")
                        break

        if matched:
            matches.append({**pattern, "match_reasons": match_reasons,
                            "matched_at": now_iso()})

    return matches


# ══════════════════════════════════════════════════════════════
#  REAL-TIME COLLABORATION (Server-Sent Events)
# ══════════════════════════════════════════════════════════════

def _init_collab_tables():
    conn = _conn()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS cases (
        id          TEXT PRIMARY KEY,
        name        TEXT NOT NULL,
        created_by  TEXT NOT NULL,
        status      TEXT DEFAULT 'open',
        notes       TEXT DEFAULT '',
        created_at  TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS case_analyses (
        case_id     TEXT NOT NULL,
        analysis_id TEXT NOT NULL,
        added_by    TEXT,
        added_at    TEXT NOT NULL,
        PRIMARY KEY (case_id, analysis_id)
    );
    CREATE TABLE IF NOT EXISTS case_comments (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id     TEXT NOT NULL,
        user_id     TEXT NOT NULL,
        user_name   TEXT,
        message     TEXT NOT NULL,
        created_at  TEXT NOT NULL
    );
    """)
    conn.commit()
    conn.close()

# _init_collab_tables()  # Table created by database.init_db()

# SSE subscriber queues: {case_id: [queue, ...]}
_sse_subscribers: Dict[str, List[queue.Queue]] = {}
_sse_lock = threading.Lock()


def sse_subscribe(case_id: str) -> queue.Queue:
    q = queue.Queue(maxsize=200)  # a stalled client is dropped, not buffered forever
    with _sse_lock:
        _sse_subscribers.setdefault(case_id, []).append(q)
    return q


def sse_unsubscribe(case_id: str, q: queue.Queue):
    with _sse_lock:
        subs = _sse_subscribers.get(case_id, [])
        if q in subs:
            subs.remove(q)


def sse_broadcast(case_id: str, event: str, data: dict):
    msg = f"event: {event}\ndata: {json.dumps(data)}\n\n"
    with _sse_lock:
        dead = []
        for q in _sse_subscribers.get(case_id, []):
            try:
                q.put_nowait(msg)
            except queue.Full:
                dead.append(q)
        for q in dead:
            _sse_subscribers[case_id].remove(q)


def create_case(user_id: str, name: str) -> str:
    cid = str(uuid.uuid4())
    with _lock:
        conn = _conn()
        conn.execute("INSERT INTO cases (id,name,created_by,created_at) VALUES (?,?,?,?)",
                     (cid, name, user_id, now_iso()))
        conn.commit(); conn.close()
    return cid


def list_cases(user_id: str) -> List[Dict]:
    conn = _conn()
    rows = conn.execute("""
        SELECT c.*, COUNT(ca.analysis_id) as analysis_count
        FROM cases c LEFT JOIN case_analyses ca ON c.id=ca.case_id
        GROUP BY c.id ORDER BY c.created_at DESC LIMIT 50
    """).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_case(case_id: str) -> Optional[Dict]:
    conn = _conn()
    row  = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if not row:
        conn.close(); return None
    d = dict(row)
    analyses = conn.execute(
        "SELECT ca.analysis_id, ca.added_by, ca.added_at, a.final_score, a.verdict "
        "FROM case_analyses ca JOIN analyses a ON ca.analysis_id=a.id WHERE ca.case_id=?",
        (case_id,)
    ).fetchall()
    comments = conn.execute(
        "SELECT * FROM case_comments WHERE case_id=? ORDER BY created_at DESC LIMIT 50",
        (case_id,)
    ).fetchall()
    conn.close()
    d["analyses"] = [dict(a) for a in analyses]
    d["comments"] = [dict(c) for c in comments]
    return d


def add_analysis_to_case(case_id: str, analysis_id: str, user_id: str):
    with _lock:
        conn = _conn()
        conn.execute("INSERT OR IGNORE INTO case_analyses (case_id,analysis_id,added_by,added_at) VALUES (?,?,?,?)",
                     (case_id, analysis_id, user_id, now_iso()))
        conn.commit(); conn.close()
    sse_broadcast(case_id, "analysis_added", {"analysis_id": analysis_id, "user_id": user_id, "ts": now_iso()})


def post_comment(case_id: str, user_id: str, user_name: str, message: str) -> Dict:
    with _lock:
        conn = _conn()
        conn.execute("INSERT INTO case_comments (case_id,user_id,user_name,message,created_at) VALUES (?,?,?,?,?)",
                     (case_id, user_id, user_name, message, now_iso()))
        conn.commit(); conn.close()
    comment = {"case_id": case_id, "user_id": user_id, "user_name": user_name,
               "message": message, "created_at": now_iso()}
    sse_broadcast(case_id, "comment", comment)
    return comment


# ══════════════════════════════════════════════════════════════
#  PDF EXPORT (reportlab)
# ══════════════════════════════════════════════════════════════
def generate_pdf_report(analysis: dict, user_name: str = "Analyst") -> bytes:
    """Generate a real PDF report using reportlab. Returns raw bytes."""
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                    TableStyle, HRFlowable, KeepTogether)
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT

    buf    = io.BytesIO()
    doc    = SimpleDocTemplate(buf, pagesize=A4,
                               topMargin=2*cm, bottomMargin=2*cm,
                               leftMargin=2*cm, rightMargin=2*cm)
    styles = getSampleStyleSheet()
    story  = []

    # Custom styles
    NAVY  = colors.HexColor("#0a2342")
    BLUE  = colors.HexColor("#1a5ebb")
    RED   = colors.HexColor("#cc2020")
    GREEN = colors.HexColor("#007a50")
    AMBER = colors.HexColor("#b06000")
    GRAY  = colors.HexColor("#666666")
    LGRAY = colors.HexColor("#f5f5f5")

    h1 = ParagraphStyle("H1", fontSize=18, textColor=NAVY, spaceAfter=4, spaceBefore=12, fontName="Helvetica-Bold")
    h2 = ParagraphStyle("H2", fontSize=13, textColor=BLUE, spaceAfter=4, spaceBefore=10, fontName="Helvetica-Bold")
    body = ParagraphStyle("Body", fontSize=10, spaceAfter=4, leading=15)
    mono = ParagraphStyle("Mono", fontSize=9, fontName="Courier", spaceAfter=3, leading=13, textColor=GRAY)
    center = ParagraphStyle("Ctr", fontSize=10, alignment=TA_CENTER)

    score   = analysis.get("final_score") or analysis.get("score", 0)
    verdict = analysis.get("verdict","UNKNOWN")
    vcol    = {"CLEAN":GREEN,"LOW":BLUE,"MEDIUM":AMBER,"HIGH":RED,"CRITICAL":RED}.get(verdict,GRAY)
    ts      = analysis.get("created_at","—")
    aid     = analysis.get("id","—")[:8].upper()

    raw_tech = analysis.get("engine_results") or analysis.get("techniques",[])
    if isinstance(raw_tech,str):
        try: raw_tech=json.loads(raw_tech)
        except: raw_tech=[]
    techniques = raw_tech if isinstance(raw_tech,list) else []

    anom = analysis.get("anomalies_detail") or analysis.get("all_anomalies",[])
    payloads = analysis.get("payloads",[])
    if isinstance(payloads,str):
        try: payloads=json.loads(payloads)
        except: payloads=[]
    ai_raw = analysis.get("ai_commentary") or analysis.get("ai",{})
    if isinstance(ai_raw,str):
        try: ai_raw=json.loads(ai_raw)
        except: ai_raw={}

    # ── HEADER
    story.append(Paragraph("ATSP FORENSIC REPORT", h1))
    story.append(Paragraph("Arabic Text Steganography Detection Platform", ParagraphStyle("sub",fontSize=11,textColor=BLUE)))
    story.append(HRFlowable(width="100%", thickness=2, color=NAVY, spaceAfter=8))
    meta = [
        ["Report ID:", aid, "Analyst:", user_name],
        ["Timestamp:", ts, "Input Length:", f"{analysis.get('input_length',0):,} chars"],
    ]
    tbl = Table(meta, colWidths=[3*cm,6*cm,3*cm,6*cm])
    tbl.setStyle(TableStyle([("FONTSIZE",   (0,0),(-1,-1), 9),
                              ("TEXTCOLOR",  (0,0),(0,-1),  GRAY),
                              ("TEXTCOLOR",  (2,0),(2,-1),  GRAY),
                              ("FONTNAME",   (0,0),(0,-1),  "Helvetica-Bold"),
                              ("FONTNAME",   (2,0),(2,-1),  "Helvetica-Bold"),
                              ("BOTTOMPADDING",(0,0),(-1,-1),4)]))
    story += [tbl, Spacer(1, 0.4*cm)]

    # ── EXECUTIVE SUMMARY
    story.append(Paragraph("Executive Summary", h2))
    story.append(HRFlowable(width="100%", thickness=1, color=BLUE, spaceAfter=6))
    sum_data = [
        ["THREAT SCORE", f"{round(score*100)}%", "VERDICT", verdict,
         "ANOMALIES", str(analysis.get("anomaly_count", len(anom))),
         "PAYLOADS", str(len(payloads))]
    ]
    st = Table(sum_data, colWidths=[3*cm,2.5*cm,2.5*cm,2.5*cm,2.5*cm,2*cm,2.5*cm,2*cm])
    st.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(-1,-1), LGRAY),
        ("TEXTCOLOR",    (1,0),(1,0),   vcol),
        ("TEXTCOLOR",    (3,0),(3,0),   vcol),
        ("FONTNAME",     (0,0),(-1,-1), "Helvetica-Bold"),
        ("FONTSIZE",     (0,0),(-1,-1), 9),
        ("FONTSIZE",     (1,0),(1,0),   16),
        ("FONTSIZE",     (3,0),(3,0),   13),
        ("ALIGN",        (0,0),(-1,-1), "CENTER"),
        ("VALIGN",       (0,0),(-1,-1), "MIDDLE"),
        ("GRID",         (0,0),(-1,-1), 0.5, colors.white),
        ("ROWBACKGROUNDS",(0,0),(-1,-1),[LGRAY]),
        ("TOPPADDING",   (0,0),(-1,-1), 8),
        ("BOTTOMPADDING",(0,0),(-1,-1), 8),
    ]))
    story += [st, Spacer(1, 0.5*cm)]

    if ai_raw and ai_raw.get("overall_assessment"):
        story.append(Paragraph(f"<b>AI Assessment:</b> {_xe(ai_raw['overall_assessment'])}", body))
    story.append(Spacer(1, 0.3*cm))

    # ── ENGINE RESULTS
    story.append(Paragraph("Detection Engine Results", h2))
    story.append(HRFlowable(width="100%", thickness=1, color=BLUE, spaceAfter=6))
    eng_data = [["Engine","Score","Count","Detail"]]
    for t in techniques:
        sc = round((t.get("score",0))*100)
        eng_data.append([t.get("label","—"), f"{sc}%", str(t.get("count","—")), t.get("detail","—")])
    et = Table(eng_data, colWidths=[4.5*cm,2*cm,2*cm,10*cm])
    et.setStyle(TableStyle([
        ("BACKGROUND",    (0,0),(-1,0),  NAVY),
        ("TEXTCOLOR",     (0,0),(-1,0),  colors.white),
        ("FONTNAME",      (0,0),(-1,0),  "Helvetica-Bold"),
        ("FONTSIZE",      (0,0),(-1,-1), 9),
        ("GRID",          (0,0),(-1,-1), 0.5, colors.HexColor("#dddddd")),
        ("ROWBACKGROUNDS",(0,1),(-1,-1), [colors.white, LGRAY]),
        ("TOPPADDING",    (0,0),(-1,-1), 5),
        ("BOTTOMPADDING", (0,0),(-1,-1), 5),
    ]))
    story += [et, Spacer(1, 0.4*cm)]

    # ── ANOMALIES
    story.append(Paragraph(f"Detected Anomalies ({len(anom)} total, showing top 20)", h2))
    story.append(HRFlowable(width="100%", thickness=1, color=BLUE, spaceAfter=6))
    anom_data = [["Severity","Codepoint","Name","Engine","Position"]]
    SEV_COL_PDF = {"HIGH":RED,"MEDIUM":AMBER,"LOW":colors.HexColor("#3a7fdd")}
    for a in anom[:20]:
        cp  = a.get("codepoint") or a.get("cp",0)
        sev = a.get("severity") or a.get("sev","LOW")
        anom_data.append([sev, f"U+{cp:04X}", a.get("name","—"), a.get("engine","—"), str(a.get("position") or a.get("pos","—"))])
    at = Table(anom_data, colWidths=[2.5*cm,2.5*cm,5*cm,3.5*cm,4*cm])
    at.setStyle(TableStyle([
        ("BACKGROUND",    (0,0),(-1,0),  NAVY),
        ("TEXTCOLOR",     (0,0),(-1,0),  colors.white),
        ("FONTNAME",      (0,0),(-1,0),  "Helvetica-Bold"),
        ("FONTSIZE",      (0,0),(-1,-1), 8),
        ("GRID",          (0,0),(-1,-1), 0.5, colors.HexColor("#dddddd")),
        ("ROWBACKGROUNDS",(0,1),(-1,-1), [colors.white, LGRAY]),
        ("TOPPADDING",    (0,0),(-1,-1), 4),
        ("BOTTOMPADDING", (0,0),(-1,-1), 4),
    ]))
    story += [at, Spacer(1, 0.4*cm)]

    # ── PAYLOADS
    if payloads:
        story.append(Paragraph("Decoded Payloads", h2))
        story.append(HRFlowable(width="100%", thickness=1, color=BLUE, spaceAfter=6))
        for p in payloads:
            story.append(Paragraph(f"<b>{_xe(p.get('method','—'))}</b> — Confidence: {round(p.get('confidence',0)*100)}%", body))
            story.append(Paragraph(f'"{_xe(p.get("decoded",""))}"', mono))
        story.append(Spacer(1, 0.3*cm))

    # ── AI COMMENTARY
    if ai_raw and isinstance(ai_raw, dict):
        story.append(Paragraph("AI Forensic Commentary", h2))
        story.append(HRFlowable(width="100%", thickness=1, color=BLUE, spaceAfter=6))
        if ai_raw.get("most_likely_technique"):
            story.append(Paragraph(f"<b>Most Likely Technique:</b> {_xe(ai_raw['most_likely_technique'])}", body))
        findings = ai_raw.get("key_findings",[]) or []
        if findings:
            story.append(Paragraph("<b>Key Findings:</b>", body))
            for f in findings:
                story.append(Paragraph(f"  • {_xe(f)}", body))
        actions = ai_raw.get("recommended_actions",[]) or []
        if actions:
            story.append(Paragraph("<b>Recommended Actions:</b>", body))
            for a in actions:
                story.append(Paragraph(f"  → {_xe(a)}", body))
        story.append(Spacer(1, 0.3*cm))

    # ── FOOTER NOTE
    story.append(HRFlowable(width="100%", thickness=1, color=GRAY, spaceAfter=4))
    story.append(Paragraph(f"Generated by ATSP v2.0 — {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M')} UTC — Arabic Text Steganography Platform", center))

    doc.build(story)
    return buf.getvalue()


# ══════════════════════════════════════════════════════════════
#  TEXT COMPARISON
# ══════════════════════════════════════════════════════════════
def compare_texts(text_a: str, text_b: str) -> Dict:
    """
    Side-by-side forensic comparison of two Arabic texts.
    Returns structural differences, unique anomalies, and differential score.
    """
    from app.engines import run_analysis
    result_a = run_analysis(text_a)
    result_b = run_analysis(text_b)

    # Per-engine score diff
    scores_a = {t["id"]: t["score"] for t in result_a["techniques"]}
    scores_b = {t["id"]: t["score"] for t in result_b["techniques"]}
    engine_diff = {eid: round(scores_b.get(eid,0) - scores_a.get(eid,0), 4)
                   for eid in set(list(scores_a.keys()) + list(scores_b.keys()))}

    # Character-level diff (positions present in one but not other)
    pos_a = set(a["pos"] for a in result_a["all_anomalies"])
    pos_b = set(b["pos"] for b in result_b["all_anomalies"])
    unique_a = len(pos_a - pos_b)
    unique_b = len(pos_b - pos_a)

    # Unicode diversity comparison
    cpa = set(ord(c) for c in text_a if ord(c) > 0x7F)
    cpb = set(ord(c) for c in text_b if ord(c) > 0x7F)
    new_codepoints = sorted(cpb - cpa)

    return {
        "text_a": {"score": result_a["score"], "verdict": result_a["verdict"],
                   "anomalies": len(result_a["all_anomalies"]),
                   "techniques": result_a["techniques"]},
        "text_b": {"score": result_b["score"], "verdict": result_b["verdict"],
                   "anomalies": len(result_b["all_anomalies"]),
                   "techniques": result_b["techniques"]},
        "score_delta":      round(result_b["score"] - result_a["score"], 4),
        "anomaly_delta":    len(result_b["all_anomalies"]) - len(result_a["all_anomalies"]),
        "engine_diff":      engine_diff,
        "unique_anomalies_a": unique_a,
        "unique_anomalies_b": unique_b,
        "new_codepoints":   [{"cp": cp, "hex": f"U+{cp:04X}"} for cp in new_codepoints[:20]],
        "verdict":          "B_MORE_SUSPICIOUS" if result_b["score"] > result_a["score"]
                            else "A_MORE_SUSPICIOUS" if result_a["score"] > result_b["score"]
                            else "SIMILAR",
    }
