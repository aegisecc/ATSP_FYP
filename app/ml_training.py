"""
ATSP — ML Training Pipeline
Upload labelled samples → extract features → train GradientBoosting classifier
→ track accuracy metrics per training run.
"""
import json
import uuid
import datetime
import threading
import pickle
import os
from pathlib import Path
from typing import List, Dict, Optional, Tuple
from app.engines      import run_analysis, ENGINE_WEIGHTS
from app.database     import _conn, _lock, now_iso
from app.logger_setup import get_logger

log = get_logger("atsp.ml")

import os as _os
_default_models = Path(__file__).parent.parent / "data" / "models"
MODEL_DIR  = Path(_os.environ.get("ATSP_MODELS_DIR", str(_default_models)))
MODEL_DIR.mkdir(parents=True, exist_ok=True)
MODEL_PATH = MODEL_DIR / "stego_classifier.pkl"
METRICS_PATH = MODEL_DIR / "training_history.json"

_model = None
_model_lock = threading.Lock()


def _init_ml_tables_DISABLED():
    conn = _conn()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS ml_samples (
        id          TEXT PRIMARY KEY,
        user_id     TEXT,
        text        TEXT NOT NULL,
        label       INTEGER NOT NULL,  -- 1=stego, 0=clean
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
    """)
    conn.commit()
    conn.close()


# _init_ml_tables()  # Tables created by database.init_db()


# ── FEATURE EXTRACTION ────────────────────────────────────────
def extract_features(text: str) -> List[float]:
    """
    Extract 16 handcrafted features from text for ML classification.
    Does NOT run full analysis pipeline — uses fast per-engine scorers only.
    """
    from app.engines import (engine_zw, engine_kashida, engine_diac,
                              engine_uvars, engine_stat, engine_homo,
                              engine_wspc, engine_smix)
    engines = [engine_zw, engine_kashida, engine_diac, engine_uvars,
               engine_stat, engine_homo, engine_wspc, engine_smix]
    feats = []
    for eng in engines:
        try:
            r = eng(text)
            feats.append(r.get("score", 0))
            feats.append(r.get("count", 0) / max(len(text), 1) * 1000)
        except Exception:
            feats.extend([0.0, 0.0])
    return feats   # 16 features


# ── SAMPLE MANAGEMENT ────────────────────────────────────────
def add_sample(user_id: str, text: str, label: int, technique: str = None) -> str:
    sid = str(uuid.uuid4())
    with _lock:
        conn = _conn()
        conn.execute(
            "INSERT INTO ml_samples (id,user_id,text,label,technique,created_at) VALUES (?,?,?,?,?,?)",
            (sid, user_id, text[:5000], label, technique, now_iso())
        )
        conn.commit()
        conn.close()
    log.info("ML sample added: label=%d technique=%s user=%s", label, technique, user_id,
             extra={"user_id": user_id})
    return sid


def get_sample_stats() -> Dict:
    conn = _conn()
    total  = conn.execute("SELECT COUNT(*) FROM ml_samples").fetchone()[0]
    stego  = conn.execute("SELECT COUNT(*) FROM ml_samples WHERE label=1").fetchone()[0]
    clean  = conn.execute("SELECT COUNT(*) FROM ml_samples WHERE label=0").fetchone()[0]
    techs  = conn.execute("SELECT technique, COUNT(*) as c FROM ml_samples WHERE technique IS NOT NULL GROUP BY technique").fetchall()
    conn.close()
    return {"total": total, "stego": stego, "clean": clean,
            "techniques": {r["technique"]: r["c"] for r in techs}}


def list_runs(limit: int = 20) -> List[Dict]:
    conn = _conn()
    rows = conn.execute(
        "SELECT id,status,n_samples,accuracy,f1_score,created_at,finished_at "
        "FROM ml_runs ORDER BY created_at DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── TRAINING ─────────────────────────────────────────────────
_train_slot = threading.Lock()


def _train_and_release(run_id: str, user_id: str):
    try:
        _train(run_id, user_id)
    finally:
        _train_slot.release()


def start_training(user_id: str) -> Tuple[bool, str, str]:
    """
    Kick off a training run in background.
    Returns (ok, message, run_id).
    """
    stats = get_sample_stats()
    if stats["total"] < 20:
        return False, f"Need at least 20 samples (have {stats['total']}). Add more via ML Training page.", ""
    if stats["stego"] < 5 or stats["clean"] < 5:
        return False, "Need at least 5 samples of each class (stego and clean).", ""

    if not _train_slot.acquire(blocking=False):
        return False, "A training run is already in progress.", ""

    run_id = str(uuid.uuid4())
    with _lock:
        conn = _conn()
        conn.execute(
            "INSERT INTO ml_runs (id,user_id,status,n_samples,n_stego,n_clean,created_at) VALUES (?,?,?,?,?,?,?)",
            (run_id, user_id, "running", stats["total"], stats["stego"], stats["clean"], now_iso())
        )
        conn.commit()
        conn.close()
    threading.Thread(target=_train_and_release, args=(run_id, user_id), daemon=True).start()
    return True, "Training started.", run_id


def _train(run_id: str, user_id: str):
    global _model
    logs = []
    try:
        import numpy as np
        from sklearn.ensemble import GradientBoostingClassifier
        from sklearn.model_selection import cross_val_score, StratifiedKFold
        from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
        from sklearn.preprocessing import StandardScaler
        from sklearn.pipeline import Pipeline

        # Load samples
        conn = _conn()
        rows = conn.execute("SELECT text, label FROM ml_samples").fetchall()
        conn.close()
        logs.append(f"Loaded {len(rows)} samples")

        X, y = [], []
        for row in rows:
            try:
                feats = extract_features(row["text"])
                X.append(feats)
                y.append(row["label"])
            except Exception as e:
                logs.append(f"Feature extraction failed: {e}")

        X = np.array(X, dtype=float)
        y = np.array(y, dtype=int)
        logs.append(f"Features extracted: X={X.shape}, class balance={y.mean():.2f}")

        # Build pipeline
        clf = Pipeline([
            ("scaler", StandardScaler()),
            ("gbc", GradientBoostingClassifier(
                n_estimators=200, learning_rate=0.05,
                max_depth=4, subsample=0.8, random_state=42
            ))
        ])

        # Cross-validation
        cv    = StratifiedKFold(n_splits=min(5, int(len(y)/4)), shuffle=True, random_state=42)
        accs  = cross_val_score(clf, X, y, cv=cv, scoring="accuracy")
        f1s   = cross_val_score(clf, X, y, cv=cv, scoring="f1")
        logs.append(f"CV Accuracy: {accs.mean():.3f} ± {accs.std():.3f}")
        logs.append(f"CV F1:       {f1s.mean():.3f} ± {f1s.std():.3f}")

        # Final fit on all data
        clf.fit(X, y)
        y_pred = clf.predict(X)
        acc  = accuracy_score(y, y_pred)
        prec = precision_score(y, y_pred, zero_division=0)
        rec  = recall_score(y, y_pred, zero_division=0)
        f1   = f1_score(y, y_pred, zero_division=0)
        logs.append(f"Final Accuracy={acc:.3f} Precision={prec:.3f} Recall={rec:.3f} F1={f1:.3f}")

        # Feature importances
        gbc_step = clf.named_steps["gbc"]
        feature_names = []
        for name in ["ZW","Kashida","Diac","UVars","Stat","Homo","WS","SMix"]:
            feature_names += [f"{name}_score", f"{name}_density"]
        importances = dict(zip(feature_names, gbc_step.feature_importances_.tolist()))

        # Save model
        model_path = str(MODEL_DIR / f"model_{run_id[:8]}.pkl")
        with open(model_path, "wb") as fh:
            pickle.dump(clf, fh)
        # Also save as current best
        with open(MODEL_PATH, "wb") as fh:
            pickle.dump(clf, fh)

        with _model_lock:
            _model = clf

        logs.append("Model saved to disk.")

        with _lock:
            conn = _conn()
            conn.execute("""
                UPDATE ml_runs SET status=?,accuracy=?,precision_s=?,recall_s=?,f1_score=?,
                feature_importances=?,model_path=?,log=?,finished_at=? WHERE id=?
            """, ("done", acc, prec, rec, f1, json.dumps(importances),
                  model_path, "\n".join(logs), now_iso(), run_id))
            conn.commit()
            conn.close()
        log.info("ML training complete: acc=%.3f f1=%.3f run=%s", acc, f1, run_id[:8],
                 extra={"user_id": user_id})

    except Exception as e:
        logs.append(f"ERROR: {e}")
        with _lock:
            conn = _conn()
            conn.execute("UPDATE ml_runs SET status=?,log=?,finished_at=? WHERE id=?",
                         ("failed", "\n".join(logs), now_iso(), run_id))
            conn.commit()
            conn.close()
        log.error("ML training failed: %s", e, extra={"user_id": user_id})


def get_run(run_id: str) -> Optional[Dict]:
    conn = _conn()
    row  = conn.execute("SELECT * FROM ml_runs WHERE id=?", (run_id,)).fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    if d.get("feature_importances"):
        try: d["feature_importances"] = json.loads(d["feature_importances"])
        except: pass
    return d


def ml_predict(text: str) -> Optional[Dict]:
    """Use trained model to classify text. Returns None if no model loaded."""
    global _model
    with _model_lock:
        if _model is None and MODEL_PATH.exists():
            try:
                with open(MODEL_PATH, "rb") as fh:
                    _model = pickle.load(fh)
            except Exception:
                return None
        if _model is None:
            return None
        try:
            import numpy as np
            feats = extract_features(text)
            X     = np.array([feats])
            proba = _model.predict_proba(X)[0]
            return {
                "ml_score":        round(float(proba[1]), 4),
                "classification":  "STEGANOGRAPHIC" if proba[1] > 0.6 else "NATURAL",
                "confidence":      round(float(max(proba)), 4),
            }
        except Exception as e:
            log.error("ML predict failed: %s", e)
            return None
