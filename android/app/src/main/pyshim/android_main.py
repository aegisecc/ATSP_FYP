"""
Android entry point: boots the ATSP backend inside the app process.

MainActivity calls start(files_dir, static_dir) once per process; the HTTP
server then runs on daemon threads and the WebView talks to it over loopback.
"""
import os

_server = None
# A fixed port keeps the WebView origin stable, so localStorage (the login
# session) survives app restarts. Fall back to neighbours if it is taken.
PORTS = range(7890, 7900)


def start(files_dir: str, static_dir: str) -> int:
    global _server
    if _server is not None:
        return _server.server_address[1]

    data = os.path.join(files_dir, "atsp")
    os.environ["ATSP_DATA_HOME"] = data
    os.environ["ATSP_REPORTS_DIR"] = os.path.join(data, "reports")
    os.environ["ATSP_MODELS_DIR"] = os.path.join(data, "models")
    os.environ["ATSP_LOG_DIR"] = os.path.join(data, "logs")
    os.environ["ATSP_STATIC_DIR"] = static_dir

    from app.database import (init_db, migrate_db, cleanup_expired_sessions,
                              DB_PATH, _conn)
    from app.logger_setup import setup_logging

    init_db()
    migrate_db()
    cleanup_expired_sessions()
    log = setup_logging(DB_PATH, level="INFO")

    conn = _conn()
    users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    conn.close()
    if users == 0:
        from app.auth import register
        register("test@atsp.ai", "password123", "Demo Analyst")

    from app.server import start_server
    last_err = None
    for port in PORTS:
        try:
            _server = start_server("127.0.0.1", port)
            break
        except OSError as e:
            last_err = e
    else:
        raise RuntimeError(f"No free port in {PORTS.start}-{PORTS.stop - 1}: {last_err}")

    log.info("ATSP Android backend on port %d (data: %s)", _server.server_address[1], data)
    return _server.server_address[1]
