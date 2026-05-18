"""
ATSP — Enhanced structured logging:
  - Console with color-coded levels
  - Rotating file (10 MB × 5)
  - SQLite sink with full forensic metadata
"""
import logging
import logging.handlers
import json
import sqlite3
import threading
import datetime
import traceback
from pathlib import Path

import os as _os
# Use persistent dir set by database.py, fallback to app dir
_default_log = Path(__file__).parent.parent / "logs"
LOG_DIR = Path(_os.environ.get("ATSP_LOG_DIR", str(_default_log)))
LOG_DIR.mkdir(parents=True, exist_ok=True)


class ColorFormatter(logging.Formatter):
    """ANSI color codes for terminal output."""
    COLORS = {
        "DEBUG":    "\033[36m",   # Cyan
        "INFO":     "\033[32m",   # Green
        "WARNING":  "\033[33m",   # Yellow
        "ERROR":    "\033[31m",   # Red
        "CRITICAL": "\033[35m",   # Magenta
    }
    RESET = "\033[0m"

    def format(self, record):
        color = self.COLORS.get(record.levelname, "")
        record.levelname = f"{color}{record.levelname:<8}{self.RESET}"
        return super().format(record)


class SQLiteHandler(logging.Handler):
    """Write rich log records to the database for in-app log viewer."""

    def __init__(self, db_path: str):
        super().__init__()
        self.db_path = db_path
        self._lock   = threading.Lock()
        self._init_table()

    def _conn(self):
        c = sqlite3.connect(self.db_path, check_same_thread=False)
        c.row_factory = sqlite3.Row
        return c

    def _init_table(self):
        with self._lock:
            conn = self._conn()
            conn.execute("""
                CREATE TABLE IF NOT EXISTS system_logs (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts        TEXT NOT NULL,
                    level     TEXT NOT NULL,
                    logger    TEXT,
                    message   TEXT NOT NULL,
                    module    TEXT,
                    func      TEXT,
                    lineno    INTEGER,
                    extra     TEXT,
                    user_id   TEXT,
                    ip        TEXT,
                    duration_ms REAL,
                    exception TEXT
                )
            """)
            conn.commit(); conn.close()

    def emit(self, record):
        try:
            ts = datetime.datetime.utcfromtimestamp(record.created).strftime("%Y-%m-%d %H:%M:%S")
            # Collect rich extra fields
            extra = {}
            skip  = {"name","msg","args","levelname","levelno","pathname","filename",
                     "module","exc_info","exc_text","stack_info","lineno","funcName",
                     "created","msecs","relativeCreated","thread","threadName",
                     "processName","process","message","taskName"}
            for k, v in record.__dict__.items():
                if k not in skip:
                    try:
                        json.dumps(v)
                        extra[k] = v
                    except Exception:
                        extra[k] = str(v)

            msg = self.format(record)
            # Strip ANSI codes for DB storage
            import re
            msg = re.sub(r'\033\[[0-9;]*m', '', msg)

            exc_text = None
            if record.exc_info:
                exc_text = "".join(traceback.format_exception(*record.exc_info))

            with self._lock:
                conn = self._conn()
                conn.execute("""
                    INSERT INTO system_logs
                    (ts,level,logger,message,module,func,lineno,extra,user_id,ip,duration_ms,exception)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    ts, record.levelname, record.name, msg,
                    record.module, record.funcName, record.lineno,
                    json.dumps(extra) if extra else None,
                    extra.get("user_id"), extra.get("ip"),
                    extra.get("duration_ms"), exc_text
                ))
                conn.commit(); conn.close()
        except Exception:
            self.handleError(record)


def get_logger(name: str = "atsp") -> logging.Logger:
    return logging.getLogger(name)


def setup_logging(db_path: str, level: str = "INFO") -> logging.Logger:
    root = logging.getLogger("atsp")
    root.setLevel(getattr(logging, level.upper(), logging.DEBUG))
    if root.handlers:
        return root

    fmt_plain = logging.Formatter(
        "[%(asctime)s] %(levelname)-8s %(name)-20s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    fmt_color = ColorFormatter(
        "[%(asctime)s] %(levelname)s %(name)-20s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    # Console — colorized
    ch = logging.StreamHandler()
    ch.setFormatter(fmt_color)
    ch.setLevel(logging.DEBUG)
    root.addHandler(ch)

    # Rotating file — plain text, 10 MB × 5
    fh = logging.handlers.RotatingFileHandler(
        LOG_DIR / "atsp.log", maxBytes=10*1024*1024,
        backupCount=5, encoding="utf-8"
    )
    fh.setFormatter(fmt_plain)
    fh.setLevel(logging.DEBUG)
    root.addHandler(fh)

    # SQLite sink
    sh = SQLiteHandler(db_path)
    sh.setFormatter(fmt_plain)
    sh.setLevel(logging.DEBUG)
    root.addHandler(sh)

    root.info("ATSP logging ready — dir: %s", LOG_DIR)
    return root
