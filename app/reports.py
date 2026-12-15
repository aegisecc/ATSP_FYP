"""
ATSP — Professional HTML report generator (print-to-PDF capable)
"""
import json
import datetime
from html import escape as _e
from pathlib import Path
from typing import Dict, Any, List, Optional

import os as _os
_default_reports = Path(__file__).parent.parent / "reports"
REPORTS_DIR = Path(_os.environ.get("ATSP_REPORTS_DIR", str(_default_reports)))
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

VERDICT_COLOR = {
    "CLEAN":    "#007a50",
    "LOW":      "#0055bb",
    "MEDIUM":   "#b06000",
    "HIGH":     "#cc2020",
    "CRITICAL": "#8b0000",
}

SEV_COLOR = {"HIGH": "#e53535", "MEDIUM": "#e09000", "LOW": "#3a7fdd"}


def pct(score: float) -> str:
    return f"{round(score * 100)}%"


def _bar(score: float, color: str) -> str:
    w = round(score * 100)
    return (f'<div style="background:#e0e0e0;border-radius:3px;height:8px;width:100%;margin:3px 0">'
            f'<div style="background:{color};width:{w}%;height:100%;border-radius:3px"></div></div>')


def _badge(text: str, color: str) -> str:
    return (f'<span style="background:{color}20;color:{color};border:1px solid {color}60;'
            f'padding:2px 8px;border-radius:3px;font-size:11px;font-weight:bold;'
            f'font-family:monospace;letter-spacing:1px">{text}</span>')


def _table_row(cells: List[str], header: bool = False, bg: str = "") -> str:
    tag  = "th" if header else "td"
    bgs  = f'background:{bg};' if bg else ""
    bold = "font-weight:600;" if header else ""
    cell_html = "".join(
        f'<{tag} style="padding:8px 12px;border-bottom:1px solid #dde;{bgs}{bold}text-align:left">{c}</{tag}>'
        for c in cells
    )
    return f"<tr>{cell_html}</tr>"


def generate_html_report(analysis: Dict, user_name: str = "Analyst") -> str:
    """
    Build a standalone, print-ready HTML report from an analysis dict.
    Returns the HTML string.
    """
    score     = analysis.get("final_score") or analysis.get("score", 0)
    verdict   = analysis.get("verdict", "UNKNOWN")
    vcol      = VERDICT_COLOR.get(verdict, "#888")
    ts        = analysis.get("created_at", datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"))
    aid       = analysis.get("id", "N/A")
    techniques: List[Dict] = []

    raw_tech = analysis.get("engine_results") or analysis.get("techniques", [])
    if isinstance(raw_tech, str):
        try:   raw_tech = json.loads(raw_tech)
        except: raw_tech = []
    techniques = raw_tech if isinstance(raw_tech, list) else []

    payloads_raw = analysis.get("payloads", [])
    if isinstance(payloads_raw, str):
        try:   payloads_raw = json.loads(payloads_raw)
        except: payloads_raw = []

    ai_raw = analysis.get("ai_commentary") or analysis.get("ai", {})
    if isinstance(ai_raw, str):
        try:   ai_raw = json.loads(ai_raw)
        except: ai_raw = {}

    anomalies   = analysis.get("anomalies_detail") or analysis.get("all_anomalies", [])
    input_text  = analysis.get("input_text", "")[:500]
    clean_text  = analysis.get("clean_text") or analysis.get("clean", "")

    # ── Engine rows ────────────────────────────────────────────
    engine_rows = ""
    for t in techniques:
        eng_score = t.get("score", 0)
        col = (VERDICT_COLOR["HIGH"] if eng_score > 0.7
               else VERDICT_COLOR["MEDIUM"] if eng_score > 0.4
               else VERDICT_COLOR["CLEAN"])
        engine_rows += _table_row([
            f'<b>{_e(str(t.get("label","—")))}</b>',
            _badge(f'{round(eng_score*100)}%', col),
            _bar(eng_score, col),
            _e(str(t.get("count","—"))),
            _e(str(t.get("detail","—")))
        ])

    # ── Anomaly rows (top 30) ──────────────────────────────────
    anom_rows = ""
    for a in anomalies[:30]:
        sev  = a.get("severity") or a.get("sev", "LOW")
        scol = SEV_COLOR.get(sev, "#888")
        cp   = a.get("codepoint") or a.get("cp", 0)
        anom_rows += _table_row([
            _badge(sev, scol),
            f'U+{cp:04X}',
            _e(str(a.get("name","—"))),
            _e(str(a.get("engine","—"))),
            _e(str(a.get("detail","—"))),
        ])
    if not anom_rows:
        anom_rows = '<tr><td colspan="5" style="padding:12px;text-align:center;color:#888">No anomalies detected</td></tr>'

    # ── Payload rows ──────────────────────────────────────────
    payload_rows = ""
    for p in payloads_raw:
        conf  = p.get("confidence", 0)
        ccol  = VERDICT_COLOR["CLEAN"] if conf > 0.8 else VERDICT_COLOR["MEDIUM"]
        payload_rows += _table_row([
            _e(str(p.get("method","—"))),
            _badge(f'{round(conf*100)}%', ccol),
            f'<code style="background:#f4f4f4;padding:2px 6px;border-radius:3px">{_e(str(p.get("decoded","—")))}</code>',
        ])
    if not payload_rows:
        payload_rows = '<tr><td colspan="3" style="padding:12px;text-align:center;color:#888">No decodable payloads found</td></tr>'

    # ── AI section ────────────────────────────────────────────
    ai_html = ""
    if ai_raw and isinstance(ai_raw, dict):
        ai_risk  = _e(str(ai_raw.get("risk_level","")))
        ai_col   = VERDICT_COLOR.get(ai_risk, "#888")
        findings = ai_raw.get("key_findings",[]) or []
        actions  = ai_raw.get("recommended_actions",[]) or []
        ai_html = f"""
        <div class="section">
            <h2>AI Forensic Commentary</h2>
            <div style="background:#f8f9ff;border-left:4px solid {ai_col};padding:14px 18px;border-radius:0 6px 6px 0;margin-bottom:14px">
                {_badge(f'AI RISK: {ai_risk}', ai_col)}<br/><br/>
                <p style="margin:0;color:#333;line-height:1.7">{_e(str(ai_raw.get("overall_assessment","")))}</p>
            </div>
            {"<b>Most Likely Technique:</b> " + _e(str(ai_raw.get("most_likely_technique",""))) + "<br/><br/>" if ai_raw.get("most_likely_technique") else ""}
            {"<b>Possible Payload:</b> <code style='background:#fff3e0;padding:2px 8px;border-radius:3px'>" + _e(str(ai_raw.get("decoded_payload_guess",""))) + "</code><br/><br/>" if ai_raw.get("decoded_payload_guess") else ""}
            {("<b>Key Findings:</b><ul>" + "".join(f"<li>{_e(str(f))}</li>" for f in findings) + "</ul>") if findings else ""}
            {("<b>Recommended Actions:</b><ul>" + "".join(f"<li>{_e(str(a))}</li>" for a in actions) + "</ul>") if actions else ""}
        </div>
        """

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>ATSP Forensic Report — {_e(aid[:8].upper())}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Noto+Sans+Arabic:wght@400;600&display=swap');
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #f5f7fc; color: #1a2332; font-size: 13px; line-height: 1.6; }}
  .page {{ max-width: 960px; margin: 0 auto; background: #fff; box-shadow: 0 2px 20px rgba(0,0,0,.08); }}
  .header {{ background: linear-gradient(135deg, #0a2342, #1a5ebb); color: #fff; padding: 32px 40px; }}
  .header h1 {{ font-size: 24px; letter-spacing: 2px; margin-bottom: 4px; }}
  .header .sub {{ font-size: 12px; opacity: .7; letter-spacing: 1px; }}
  .meta {{ display: flex; gap: 32px; margin-top: 18px; }}
  .meta .item {{ font-size: 11px; opacity: .8; }}
  .meta .item b {{ display: block; font-size: 15px; opacity: 1; margin-bottom: 2px; }}
  .score-hero {{ text-align: center; padding: 36px 40px; border-bottom: 1px solid #eef; background: #fafbff; }}
  .score-pct {{ font-size: 72px; font-weight: 700; color: {vcol}; font-family: monospace; line-height: 1; }}
  .score-label {{ font-size: 20px; font-weight: 600; color: {vcol}; letter-spacing: 3px; margin-top: 6px; }}
  .score-sub {{ color: #888; font-size: 12px; margin-top: 4px; }}
  .section {{ padding: 28px 40px; border-bottom: 1px solid #eef; }}
  h2 {{ font-size: 15px; color: #0a2342; letter-spacing: 1.5px; text-transform: uppercase; margin-bottom: 16px;
        padding-bottom: 8px; border-bottom: 2px solid #1a5ebb; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  thead tr {{ background: #0a2342; color: #fff; }}
  thead th {{ padding: 10px 12px; text-align: left; font-weight: 600; letter-spacing: .5px; }}
  tbody tr:nth-child(even) {{ background: #f8f9ff; }}
  .text-box {{ background: #f8f9ff; border: 1px solid #dde; border-radius: 6px; padding: 14px 18px; direction: rtl;
               font-family: 'Noto Sans Arabic', Arial, serif; font-size: 15px; line-height: 2.1; color: #1a2332;
               max-height: 200px; overflow: hidden; margin-top: 8px; }}
  .footer {{ padding: 20px 40px; background: #f8f9ff; text-align: center; font-size: 11px; color: #aaa; }}
  @media print {{
    body {{ background: #fff; }}
    .page {{ box-shadow: none; }}
    .section {{ page-break-inside: avoid; }}
    .no-print {{ display: none; }}
  }}
</style>
</head>
<body>
<div class="page">

  <div class="header">
    <h1>🔍 ATSP FORENSIC REPORT</h1>
    <div class="sub">ARABIC TEXT STEGANOGRAPHY DETECTION PLATFORM</div>
    <div class="meta">
      <div class="item"><b>{_e(aid[:8].upper())}</b>Report ID</div>
      <div class="item"><b>{_e(str(ts))}</b>Timestamp (UTC)</div>
      <div class="item"><b>{_e(str(user_name))}</b>Analyst</div>
      <div class="item"><b>{analysis.get("input_length",0):,}</b>Input Characters</div>
    </div>
  </div>

  <div class="score-hero">
    <div class="score-pct">{pct(score)}</div>
    <div class="score-label">{_badge(verdict, vcol)}</div>
    <div class="score-sub">
      Steganography Confidence Score &nbsp;·&nbsp;
      {analysis.get("anomaly_count",len(anomalies))} anomalies detected &nbsp;·&nbsp;
      {len(payloads_raw)} payload(s) found
    </div>
    <div style="max-width:400px;margin:16px auto 0">{_bar(score, vcol)}</div>
  </div>

  <div class="section">
    <h2>Detection Engine Results</h2>
    <table>
      <thead><tr><th>Engine</th><th>Score</th><th>Confidence Bar</th><th>Count</th><th>Detail</th></tr></thead>
      <tbody>{engine_rows}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Detected Anomalies (Top 30 of {len(anomalies)})</h2>
    <table>
      <thead><tr><th>Severity</th><th>Codepoint</th><th>Name</th><th>Engine</th><th>Detail</th></tr></thead>
      <tbody>{anom_rows}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Decoded Payloads</h2>
    <table>
      <thead><tr><th>Method</th><th>Confidence</th><th>Decoded Content</th></tr></thead>
      <tbody>{payload_rows}</tbody>
    </table>
  </div>

  {ai_html}

  <div class="section">
    <h2>Input Text (First 500 Characters)</h2>
    <div class="text-box">{_e(input_text) or "—"}</div>
  </div>

  <div class="section">
    <h2>Cleaned Text (Steganography Stripped)</h2>
    <div class="text-box">{_e((clean_text or "")[:500]) or "—"}</div>
  </div>

  <div class="footer no-print">
    <p>ATSP — Arabic Text Steganography Detection Platform &nbsp;·&nbsp; {datetime.datetime.utcnow().year}</p>
    <p style="margin-top:4px">
      <button onclick="window.print()" style="padding:6px 18px;background:#1a5ebb;color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:12px">🖨 Print / Save as PDF</button>
    </p>
  </div>

</div>
</body>
</html>"""
    return html


def save_report(analysis: Dict, user_name: str = "Analyst") -> Path:
    """Write HTML report to disk and return path."""
    html = generate_html_report(analysis, user_name)
    aid  = analysis.get("id", "unknown")[:8]
    ts   = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    path = REPORTS_DIR / f"atsp_report_{aid}_{ts}.html"
    path.write_text(html, encoding="utf-8")
    return path
