"""
ATSP — Database layer
=====================
Single source of truth for ALL schema definitions.
DB lives at ~/.atsp/atsp.db — stable across restarts, updates, moves.

Design:
  - CREATE TABLE IF NOT EXISTS  → safe repeated init_db() calls
  - WAL journal mode            → concurrent reads, crash-safe writes
  - UNIQUE COLLATE NOCASE       → no duplicate email OR username
  - Automatic backups           → ~/.atsp/backups/ (keeps 14)
  - idempotent migrate_db()
"""
import hashlib
import os
import sqlite3
import threading
import json
import datetime
import uuid
from pathlib import Path
from typing import Optional, List, Dict, Any

# ── PATHS ─────────────────────────────────────────────────────
DATA_HOME  = Path(os.environ.get("ATSP_DATA_HOME") or (Path.home() / ".atsp"))
BACKUP_DIR = DATA_HOME / "backups"
DATA_HOME.mkdir(parents=True, exist_ok=True)
BACKUP_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = str(DATA_HOME / "atsp.db")

_lock = threading.Lock()


# ── CONNECTION ────────────────────────────────────────────────
def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA synchronous=NORMAL")
    c.execute("PRAGMA cache_size=-32000")
    return c


# ── BACKUP ────────────────────────────────────────────────────
def backup_db() -> Optional[Path]:
    if not Path(DB_PATH).exists():
        return None
    ts   = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    dest = BACKUP_DIR / f"atsp_{ts}.db"
    try:
        src = sqlite3.connect(DB_PATH)
        dst = sqlite3.connect(str(dest))
        src.backup(dst)
        src.close(); dst.close()
        # keep 14 most recent
        bk = sorted(BACKUP_DIR.glob("atsp_*.db"),
                    key=lambda p: p.stat().st_mtime, reverse=True)
        for old in bk[14:]:
            try: old.unlink()
            except: pass
        return dest
    except Exception:
        return None


def list_backups() -> List[Dict]:
    return [
        {"name": p.name,
         "size_kb": round(p.stat().st_size/1024, 1),
         "created": datetime.datetime.utcfromtimestamp(
             p.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")}
        for p in sorted(BACKUP_DIR.glob("atsp_*.db"),
                        key=lambda p: p.stat().st_mtime, reverse=True)
    ]


# ── SCHEMA ────────────────────────────────────────────────────
def init_db():
    DATA_HOME.mkdir(exist_ok=True)
    with _lock:
        conn = _conn()
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id           TEXT PRIMARY KEY,
            email        TEXT UNIQUE NOT NULL COLLATE NOCASE,
            name         TEXT UNIQUE NOT NULL COLLATE NOCASE,
            pw_hash      TEXT NOT NULL,
            role         TEXT DEFAULT 'analyst',
            lang         TEXT DEFAULT 'en',
            theme        TEXT DEFAULT 'dark',
            api_key      TEXT,
            totp_secret  TEXT,
            totp_enabled INTEGER DEFAULT 0,
            created_at   TEXT NOT NULL,
            last_login   TEXT
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token       TEXT PRIMARY KEY,
            user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at  TEXT NOT NULL,
            expires_at  TEXT NOT NULL,
            ip          TEXT
        );

        CREATE TABLE IF NOT EXISTS analyses (
            id              TEXT PRIMARY KEY,
            user_id         TEXT REFERENCES users(id) ON DELETE SET NULL,
            input_text      TEXT NOT NULL,
            input_length    INTEGER,
            clean_text      TEXT,
            final_score     REAL,
            verdict         TEXT,
            engine_results  TEXT,
            ai_commentary   TEXT,
            payloads        TEXT,
            created_at      TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_analyses_user    ON analyses(user_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_analyses_verdict ON analyses(verdict);

        CREATE TABLE IF NOT EXISTS anomalies (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            analysis_id TEXT NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
            engine      TEXT NOT NULL,
            position    INTEGER,
            codepoint   INTEGER,
            char_repr   TEXT,
            name        TEXT,
            severity    TEXT,
            detail      TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_anomalies_analysis ON anomalies(analysis_id);

        CREATE TABLE IF NOT EXISTS crypto_ops (
            id          TEXT PRIMARY KEY,
            user_id     TEXT REFERENCES users(id) ON DELETE SET NULL,
            operation   TEXT NOT NULL,
            algorithm   TEXT,
            method      TEXT,
            key_ref     TEXT,
            success     INTEGER DEFAULT 0,
            error_msg   TEXT,
            created_at  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS encryption_keys (
            id          TEXT PRIMARY KEY,
            user_id     TEXT REFERENCES users(id) ON DELETE CASCADE,
            name        TEXT,
            algorithm   TEXT DEFAULT 'AES-256-GCM',
            jwk_json    TEXT NOT NULL,
            created_at  TEXT NOT NULL,
            last_used   TEXT
        );

        CREATE TABLE IF NOT EXISTS batch_jobs (
            id          TEXT PRIMARY KEY,
            user_id     TEXT NOT NULL,
            name        TEXT,
            status      TEXT DEFAULT 'pending',
            total       INTEGER DEFAULT 0,
            completed   INTEGER DEFAULT 0,
            failed      INTEGER DEFAULT 0,
            results     TEXT,
            summary     TEXT,
            created_at  TEXT NOT NULL,
            finished_at TEXT
        );

        CREATE TABLE IF NOT EXISTS ml_samples (
            id          TEXT PRIMARY KEY,
            user_id     TEXT,
            text        TEXT NOT NULL,
            label       INTEGER NOT NULL,
            technique   TEXT,
            verified_by TEXT,
            created_at  TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ml_runs (
            id          TEXT PRIMARY KEY,
            user_id     TEXT,
            status      TEXT DEFAULT 'pending',
            n_samples   INTEGER,
            n_stego     INTEGER,
            n_clean     INTEGER,
            accuracy    REAL,
            precision_s REAL,
            recall_s    REAL,
            f1_score    REAL,
            feature_importances TEXT,
            model_path  TEXT,
            log         TEXT,
            created_at  TEXT NOT NULL,
            finished_at TEXT
        );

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

        CREATE TABLE IF NOT EXISTS system_logs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ts          TEXT NOT NULL,
            level       TEXT NOT NULL,
            logger      TEXT,
            message     TEXT NOT NULL,
            module      TEXT,
            func        TEXT,
            lineno      INTEGER,
            extra       TEXT,
            user_id     TEXT,
            ip          TEXT,
            duration_ms REAL,
            exception   TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_logs_ts    ON system_logs(ts DESC);
        CREATE INDEX IF NOT EXISTS idx_logs_level ON system_logs(level);
        """)
        conn.commit()
        conn.close()


def migrate_db():
    """Safe, idempotent schema migrations."""
    migrations = [
        "ALTER TABLE users ADD COLUMN totp_secret TEXT",
        "ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0",
        "ALTER TABLE system_logs ADD COLUMN module TEXT",
        "ALTER TABLE system_logs ADD COLUMN func TEXT",
        "ALTER TABLE system_logs ADD COLUMN lineno INTEGER",
        "ALTER TABLE system_logs ADD COLUMN duration_ms REAL",
        "ALTER TABLE system_logs ADD COLUMN exception TEXT",
        "ALTER TABLE crypto_ops ADD COLUMN method TEXT",
    ]
    conn = _conn()
    for sql in migrations:
        try:
            conn.execute(sql); conn.commit()
        except Exception:
            pass
    # Ensure name-uniqueness index
    try:
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_name_unique "
            "ON users(name COLLATE NOCASE)"
        )
        conn.commit()
    except Exception:
        pass
    # v1: session tokens are stored hashed. Older rows hold the raw token, so
    # drop them once; everybody signs in again.
    if conn.execute("PRAGMA user_version").fetchone()[0] < 1:
        conn.execute("DELETE FROM sessions")
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
    conn.close()


def cleanup_expired_sessions() -> int:
    with _lock:
        conn = _conn()
        n = conn.execute(
            "DELETE FROM sessions WHERE expires_at < datetime('now')"
        ).rowcount
        conn.commit(); conn.close()
    return n


def ping_db() -> bool:
    """Cheap liveness check for the public /health endpoint."""
    try:
        conn = _conn()
        try:
            conn.execute("SELECT 1 FROM users LIMIT 1").fetchone()
        finally:
            conn.close()
        return True
    except Exception:
        return False


def check_integrity() -> Dict:
    try:
        conn = _conn()
        result = conn.execute("PRAGMA quick_check").fetchone()[0]
        counts = {}
        for tbl in ("users","analyses","encryption_keys","system_logs","batch_jobs"):
            try:   counts[tbl] = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            except: counts[tbl] = -1
        conn.close()
        sz = round(Path(DB_PATH).stat().st_size/1024/1024, 2) if Path(DB_PATH).exists() else 0
        return {"ok": result=="ok", "integrity": result, "counts": counts,
                "db_path": DB_PATH, "db_size_mb": sz,
                "backups": len(list_backups())}
    except Exception as e:
        return {"ok": False, "integrity": str(e), "counts": {}, "db_path": DB_PATH}


def export_user_data(user_id: str) -> Dict:
    conn = _conn()
    def rows(sql, *a): return [dict(r) for r in conn.execute(sql, a).fetchall()]
    user = conn.execute(
        "SELECT id,email,name,role,created_at,last_login FROM users WHERE id=?",
        (user_id,)).fetchone()
    data = {
        "export_ts":  now_iso(),
        "atsp_version": "3.0",
        "user":       dict(user) if user else {},
        "analyses":   rows("SELECT id,input_length,final_score,verdict,created_at FROM analyses WHERE user_id=?", user_id),
        "crypto_ops": rows("SELECT id,operation,algorithm,method,success,created_at FROM crypto_ops WHERE user_id=?", user_id),
        "keys":       rows("SELECT id,name,algorithm,created_at FROM encryption_keys WHERE user_id=?", user_id),
        "batch_jobs": rows("SELECT id,name,status,total,completed,created_at FROM batch_jobs WHERE user_id=?", user_id),
        "cases":      rows("SELECT id,name,status,created_at FROM cases WHERE created_by=?", user_id),
        "ml_samples": rows("SELECT id,label,technique,created_at FROM ml_samples WHERE user_id=?", user_id),
    }
    conn.close()
    return data


def now_iso() -> str:
    return datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


# ── USERS ─────────────────────────────────────────────────────
def create_user(email: str, pw_hash: str, name: str, role: str = "analyst") -> Dict:
    uid = str(uuid.uuid4())
    with _lock:
        conn = _conn()
        try:
            conn.execute(
                "INSERT INTO users (id,email,name,pw_hash,role,created_at) VALUES (?,?,?,?,?,?)",
                (uid, email.strip(), name.strip(), pw_hash, role, now_iso())
            )
            conn.commit()
        except sqlite3.IntegrityError as e:
            conn.close()
            msg = str(e).lower()
            if "email" in msg:
                raise ValueError(f"Email '{email}' is already registered.")
            if "name" in msg:
                raise ValueError(f"Username '{name}' is already taken — please choose another.")
            raise ValueError("Account could not be created.")
        conn.close()
    return {"id": uid, "email": email.strip(), "name": name.strip(), "role": role}


def get_user_by_email(email: str) -> Optional[Dict]:
    conn = _conn()
    row  = conn.execute("SELECT * FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone()
    conn.close()
    return dict(row) if row else None


def get_user_by_id(uid: str) -> Optional[Dict]:
    conn = _conn()
    row  = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    conn.close()
    return dict(row) if row else None


def update_user(uid: str, **kwargs):
    if not kwargs: return
    fields = ", ".join(f"{k}=?" for k in kwargs)
    vals   = list(kwargs.values()) + [uid]
    with _lock:
        conn = _conn()
        try:
            conn.execute(f"UPDATE users SET {fields} WHERE id=?", vals)
            conn.commit()
        except sqlite3.IntegrityError as e:
            conn.close()
            msg = str(e).lower()
            if "name" in msg:
                raise ValueError(f"Username '{kwargs.get('name')}' is already taken.")
            if "email" in msg:
                raise ValueError(f"Email '{kwargs.get('email')}' is already registered.")
            raise ValueError("Update failed — duplicate value.")
        conn.close()


def list_users(limit: int = 500) -> List[Dict]:
    conn = _conn()
    rows = conn.execute(
        "SELECT id,email,name,role,created_at,last_login FROM users ORDER BY created_at DESC LIMIT ?",
        (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── SESSIONS ──────────────────────────────────────────────────
def _token_hash(token: str) -> str:
    """Only this hash is stored, so a leaked database contains no usable logins."""
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


def delete_user_sessions(user_id: str, keep_token: str = None) -> int:
    """End every session of a user, optionally keeping the one making the request."""
    with _lock:
        conn = _conn()
        n = conn.execute("DELETE FROM sessions WHERE user_id=? AND token!=?",
                         (user_id, _token_hash(keep_token) if keep_token else "")).rowcount
        conn.commit(); conn.close()
    return n


def create_session(user_id: str, ip: str = None) -> str:
    import secrets
    token = secrets.token_hex(32)
    exp   = (datetime.datetime.utcnow() + datetime.timedelta(hours=72)).strftime("%Y-%m-%d %H:%M:%S")
    with _lock:
        conn = _conn()
        conn.execute(
            "INSERT INTO sessions (token,user_id,created_at,expires_at,ip) VALUES (?,?,?,?,?)",
            (_token_hash(token), user_id, now_iso(), exp, ip)
        )
        conn.execute("UPDATE users SET last_login=? WHERE id=?", (now_iso(), user_id))
        conn.commit(); conn.close()
    return token


def get_session(token: str) -> Optional[Dict]:
    conn = _conn()
    row  = conn.execute(
        "SELECT s.*, u.email,u.name,u.role,u.lang,u.theme,u.api_key,u.totp_enabled "
        "FROM sessions s JOIN users u ON s.user_id=u.id "
        "WHERE s.token=? AND s.expires_at > datetime('now')", (_token_hash(token),)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def delete_session(token: str):
    with _lock:
        conn = _conn()
        conn.execute("DELETE FROM sessions WHERE token=?", (_token_hash(token),))
        conn.commit(); conn.close()


# ── ANALYSES ──────────────────────────────────────────────────
def save_analysis(user_id: str, input_text: str, result: Dict) -> str:
    aid  = str(uuid.uuid4())
    anom = result.get("all_anomalies", [])
    with _lock:
        conn = _conn()
        conn.execute("""
            INSERT INTO analyses
            (id,user_id,input_text,input_length,clean_text,final_score,
             verdict,engine_results,ai_commentary,payloads,created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """, (aid, user_id, input_text[:8000], len(input_text),
              result.get("clean","")[:8000], result.get("score",0),
              result.get("verdict",""),
              json.dumps(result.get("techniques",[])),
              json.dumps(result.get("ai",{})) if result.get("ai") else None,
              json.dumps(result.get("payloads",[])), now_iso()))
        for a in anom[:500]:
            conn.execute(
                "INSERT INTO anomalies "
                "(analysis_id,engine,position,codepoint,char_repr,name,severity,detail) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (aid, a.get("engine",""), a.get("pos",0), a.get("cp",0),
                 a.get("char",""), a.get("name",""),
                 a.get("sev") or a.get("severity",""), a.get("detail","")))
        conn.commit(); conn.close()
    return aid


def get_analysis(aid: str) -> Optional[Dict]:
    conn = _conn()
    row  = conn.execute("SELECT * FROM analyses WHERE id=?", (aid,)).fetchone()
    if not row: conn.close(); return None
    d = dict(row)
    for f in ("engine_results","ai_commentary","payloads"):
        if d.get(f):
            try: d[f] = json.loads(d[f])
            except: pass
    d["anomalies_detail"] = [dict(a) for a in conn.execute(
        "SELECT * FROM anomalies WHERE analysis_id=?", (aid,)).fetchall()]
    conn.close()
    return d


def can_view_analysis(aid: str, session: Dict) -> bool:
    """Owner, admin, or anyone when the analysis was shared into a case."""
    if session.get("role") == "admin":
        return True
    conn = _conn()
    row = conn.execute(
        "SELECT 1 FROM analyses a WHERE a.id=? AND (a.user_id=? OR EXISTS "
        "(SELECT 1 FROM case_analyses ca WHERE ca.analysis_id=a.id))",
        (aid, session.get("user_id"))).fetchone()
    conn.close()
    return row is not None


def owns_analysis(aid: str, user_id: str) -> bool:
    conn = _conn()
    row = conn.execute("SELECT 1 FROM analyses WHERE id=? AND user_id=?",
                       (aid, user_id)).fetchone()
    conn.close()
    return row is not None


def list_analyses(user_id: str, limit: int = 100) -> List[Dict]:
    conn = _conn()
    rows = conn.execute(
        "SELECT id,final_score,verdict,input_length,created_at "
        "FROM analyses WHERE user_id=? ORDER BY created_at DESC LIMIT ?",
        (user_id, limit)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── CRYPTO OPS ────────────────────────────────────────────────
def log_crypto_op(user_id, operation, algorithm, key_ref=None,
                  success=True, error=None, method=None):
    with _lock:
        conn = _conn()
        conn.execute(
            "INSERT INTO crypto_ops "
            "(id,user_id,operation,algorithm,method,key_ref,success,error_msg,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), user_id, operation, algorithm, method,
             key_ref, int(success), error, now_iso()))
        conn.commit(); conn.close()


# ── KEYS ──────────────────────────────────────────────────────
def save_key(user_id, name, jwk_json, algorithm="AES-256-GCM"):
    kid = str(uuid.uuid4())
    with _lock:
        conn = _conn()
        conn.execute(
            "INSERT INTO encryption_keys (id,user_id,name,algorithm,jwk_json,created_at) "
            "VALUES (?,?,?,?,?,?)",
            (kid, user_id, name, algorithm, jwk_json, now_iso()))
        conn.commit(); conn.close()
    return kid


def list_keys(user_id):
    conn = _conn()
    rows = conn.execute(
        "SELECT id,name,algorithm,created_at,last_used FROM encryption_keys "
        "WHERE user_id=? ORDER BY created_at DESC", (user_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_key(kid, user_id):
    conn = _conn()
    row  = conn.execute(
        "SELECT * FROM encryption_keys WHERE id=? AND user_id=?", (kid, user_id)).fetchone()
    conn.close()
    return dict(row) if row else None


def delete_key(kid, user_id):
    with _lock:
        conn = _conn()
        conn.execute("DELETE FROM encryption_keys WHERE id=? AND user_id=?", (kid, user_id))
        conn.commit(); conn.close()


# ── LOGS ──────────────────────────────────────────────────────
def get_logs(limit=300, level=None, user_id=None):
    conn = _conn()
    conditions, args = [], []
    if level:   conditions.append("level=?");   args.append(level)
    if user_id: conditions.append("user_id=?"); args.append(user_id)
    q = "SELECT * FROM system_logs"
    if conditions: q += " WHERE " + " AND ".join(conditions)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    rows = conn.execute(q, args).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── STATS ─────────────────────────────────────────────────────
def get_stats(user_id):
    conn = _conn()
    total   = conn.execute("SELECT COUNT(*) FROM analyses WHERE user_id=?", (user_id,)).fetchone()[0]
    threats = conn.execute(
        "SELECT COUNT(*) FROM analyses WHERE user_id=? AND verdict IN ('HIGH','CRITICAL')",
        (user_id,)).fetchone()[0]
    enc_ops = conn.execute(
        "SELECT COUNT(*) FROM crypto_ops WHERE user_id=? AND operation='encrypt'",
        (user_id,)).fetchone()[0]
    key_cnt = conn.execute(
        "SELECT COUNT(*) FROM encryption_keys WHERE user_id=?", (user_id,)).fetchone()[0]
    trend = [dict(r) for r in conn.execute("""
        SELECT date(created_at) as day, COUNT(*) as cnt
        FROM analyses WHERE user_id=? AND created_at >= date('now','-6 days')
        GROUP BY day ORDER BY day""", (user_id,)).fetchall()]
    dist = [dict(r) for r in conn.execute("""
        SELECT verdict, COUNT(*) as cnt FROM analyses
        WHERE user_id=? AND verdict IS NOT NULL GROUP BY verdict""",
        (user_id,)).fetchall()]
    conn.close()
    return {"total":total,"threats":threats,"encrypted":enc_ops,
            "keys":key_cnt,"trend":trend,"distribution":dist}
