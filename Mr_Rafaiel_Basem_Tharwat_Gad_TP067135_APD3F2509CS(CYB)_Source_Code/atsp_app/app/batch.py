"""
ATSP — Batch Analysis Engine
Processes up to 1000 documents concurrently, stores results,
and produces an aggregate summary with per-doc verdicts.
"""
import threading
import uuid
import json
import datetime
from typing import List, Dict, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
from app.engines   import run_analysis
from app.database  import save_analysis, get_analysis, _conn, _lock, now_iso
from app.logger_setup import get_logger

log = get_logger("atsp.batch")

MAX_WORKERS = 6
MAX_DOCS    = 1000


# Table created by database.init_db()

_active_jobs: Dict[str, dict] = {}   # in-memory progress for SSE streaming


def create_batch_job(user_id: str, name: str, documents: List[str]) -> str:
    docs = documents[:MAX_DOCS]
    jid  = str(uuid.uuid4())
    with _lock:
        conn = _conn()
        conn.execute(
            "INSERT INTO batch_jobs (id,user_id,name,status,total,created_at) VALUES (?,?,?,?,?,?)",
            (jid, user_id, name or f"Batch {datetime.datetime.utcnow().strftime('%H:%M:%S')}",
             "pending", len(docs), now_iso())
        )
        conn.commit()
        conn.close()
    _active_jobs[jid] = {"completed": 0, "total": len(docs), "status": "running"}
    log.info("Batch job created: %s (%d docs) — user %s", jid[:8], len(docs), user_id,
             extra={"user_id": user_id})
    # Run in background thread
    threading.Thread(target=_run_batch, args=(jid, user_id, docs), daemon=True).start()
    return jid


def _run_batch(job_id: str, user_id: str, documents: List[str]):
    results = []
    completed = failed = 0

    def analyse_one(idx_text):
        idx, text = idx_text
        try:
            r   = run_analysis(text)
            aid = save_analysis(user_id, text, r)
            return {"index": idx, "analysis_id": aid, "score": r["score"],
                    "verdict": r["verdict"], "anomaly_count": r["anomaly_count"],
                    "preview": text[:80]}
        except Exception as e:
            log.error("Batch item %d failed: %s", idx, e)
            return {"index": idx, "error": str(e), "verdict": "ERROR"}

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = {pool.submit(analyse_one, (i, t)): i for i, t in enumerate(documents)}
        for f in as_completed(futures):
            res = f.result()
            results.append(res)
            if "error" in res:
                failed += 1
            else:
                completed += 1
            # Update progress
            _active_jobs[job_id]["completed"] = completed + failed
            _active_jobs[job_id]["status"] = "running"
            _update_batch_progress(job_id, completed + failed, failed)

    # Build summary
    verdicts  = [r.get("verdict","") for r in results if "error" not in r]
    scores    = [r.get("score",0)    for r in results if "error" not in r]
    dist      = {v: verdicts.count(v) for v in set(verdicts)}
    summary   = {
        "total":      len(documents),
        "completed":  completed,
        "failed":     failed,
        "avg_score":  round(sum(scores)/len(scores), 4) if scores else 0,
        "max_score":  round(max(scores), 4) if scores else 0,
        "distribution": dist,
        "high_risk_docs": [r for r in results if r.get("verdict") in ("HIGH","CRITICAL")],
    }
    results.sort(key=lambda r: r.get("index",0))

    with _lock:
        conn = _conn()
        conn.execute(
            "UPDATE batch_jobs SET status=?,completed=?,failed=?,results=?,summary=?,finished_at=? WHERE id=?",
            ("done", completed, failed, json.dumps(results),
             json.dumps(summary), now_iso(), job_id)
        )
        conn.commit()
        conn.close()
    _active_jobs[job_id]["status"] = "done"
    log.info("Batch job done: %s — %d completed, %d failed", job_id[:8], completed, failed)


def _update_batch_progress(job_id: str, completed: int, failed: int):
    with _lock:
        conn = _conn()
        conn.execute("UPDATE batch_jobs SET completed=?,failed=? WHERE id=?",
                     (completed, failed, job_id))
        conn.commit()
        conn.close()


def get_batch_status(job_id: str, user_id: str) -> Optional[Dict]:
    conn = _conn()
    row  = conn.execute(
        "SELECT * FROM batch_jobs WHERE id=? AND user_id=?", (job_id, user_id)
    ).fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    # Merge live progress
    live = _active_jobs.get(job_id, {})
    if live:
        d["completed"] = live.get("completed", d["completed"])
    for f in ("results", "summary"):
        if d.get(f):
            try: d[f] = json.loads(d[f])
            except: pass
    return d


def list_batch_jobs(user_id: str) -> List[Dict]:
    conn = _conn()
    rows = conn.execute(
        "SELECT id,name,status,total,completed,failed,created_at,finished_at "
        "FROM batch_jobs WHERE user_id=? ORDER BY created_at DESC LIMIT 50",
        (user_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]
