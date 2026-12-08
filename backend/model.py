"""
Load the trained stacking ensemble once and score pieces of text.

Steps for each piece:  decode -> features -> clip to training range -> model
A piece with no HTML/JavaScript syntax at all cannot run code, so it is marked
safe without asking the model (this avoids false alarms on plain words).

Self-test:  python model.py
"""
import os
import re
from functools import lru_cache

import joblib
import numpy as np

from config import ATTACK_THRESHOLD, CAPS_FILE, CONFIDENT_THRESHOLD, FEATURES_FILE, MODEL_FILE
from decoder import decode_info
from features import FEATURE_NAMES, extract

CODE_SYNTAX = re.compile(r"[<>]|javascript:|vbscript:|\bon\w+\s*=|\w\s*\(|`|expression\s*\(", re.I)

_model = _cols = _caps = None


def load():
    """Load model files once. Raises FileNotFoundError with the missing path."""
    global _model, _cols, _caps
    if _model is None:
        if not os.path.exists(MODEL_FILE):
            raise FileNotFoundError(f"Model not found: {MODEL_FILE} - run models/train.py first")
        _model = joblib.load(MODEL_FILE)
        _single_thread(_model)
        _cols = joblib.load(FEATURES_FILE) if os.path.exists(FEATURES_FILE) else FEATURE_NAMES
        _caps = joblib.load(CAPS_FILE) if os.path.exists(CAPS_FILE) else {}
    return _model


def _single_thread(m):
    """Score in ONE thread: a scan scores at most a few hundred pieces, and starting a thread pool for
    every call cost more than it saved (stacking: 276 -> 136 ms for one piece, 444 -> 173 ms for 300)."""
    for est in [m, getattr(m, "final_estimator_", None), *getattr(m, "estimators_", [])]:
        for part in ([s for _, s in est.steps] if hasattr(est, "steps") else [est]):
            if part is not None and hasattr(part, "n_jobs"):
                part.n_jobs = 1


def reload():
    """Forget the cached model so the next request loads the updated file."""
    global _model, _cols, _caps
    _model = _cols = _caps = None


def is_loaded():
    try:
        load()
        return True
    except Exception:
        return False


def to_vector(raw, info=None):
    """Raw text -> feature row in the exact column order the model was trained on."""
    load()
    f = extract(info or decode_info(raw), str(raw))
    return [min(f[c], _caps[c]) if c in _caps else f[c] for c in _cols]


def score(texts):
    """Return one result dict per text: label, probability, confidence, decoded, encoded."""
    model = load()
    texts = [str(t) for t in texts]
    infos = [decode_info(t) for t in texts]
    results = [{"probability": 0.0, "note": "no HTML or JavaScript syntax"} for _ in texts]
    todo = [i for i, info in enumerate(infos) if CODE_SYNTAX.search(info["decoded"])]
    if todo:
        X = np.array([to_vector(texts[i], infos[i]) for i in todo], dtype=float)
        for i, p in zip(todo, model.predict_proba(X)[:, 1]):
            results[i] = {"probability": float(p)}
    for r, info in zip(results, infos):
        p = r["probability"]
        conf = max(p, 1 - p)
        if p >= ATTACK_THRESHOLD:
            r["label"] = "malicious" if conf >= CONFIDENT_THRESHOLD else "uncertain"
        else:
            r["label"] = "safe"
        r.update(confidence=round(conf, 4), decoded=info["decoded"], encoded=info["encoded"],
                 decode_layers=info["layers"], decode_methods=info["methods"])
    return results


def _csv_rows(path):
    """Rows of a result table written by models/train.py, numbers as floats (missing file -> [])."""
    import csv
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [{k: (float(v) if v.replace(".", "", 1).replace("-", "", 1).isdigit() else (v or None)) for k, v in r.items()}
                for r in csv.DictReader(f)]


def report():
    """Live facts about the deployed models for the dashboard (Models tab). Cached until a model, result
    or data file changes, so the dashboard always shows what is really deployed without re-computing."""
    from config import BEHAVIOUR_META, DATASET, LOGS_DIR, MODELS_DIR, VALIDATION_FILE
    files = [MODEL_FILE, DATASET, VALIDATION_FILE, BEHAVIOUR_META] + \
            [os.path.join(MODELS_DIR, f) for f in ("model_comparison.csv", "robustness.csv", "lofo_results.csv")] + \
            [os.path.join(LOGS_DIR, "real_site_eval.json")]
    return _report(tuple((f, os.path.getmtime(f) if os.path.exists(f) else None) for f in files))


@lru_cache(maxsize=2)
def _report(files):
    import json
    from datetime import datetime
    import pandas as pd
    from config import MODEL_CHOICE
    model_file, dataset, validation, behaviour, comparison, robustness, lofo, real_sites = (f for f, _ in files)
    out = {"deployed": "Stacking ensemble" if MODEL_CHOICE == "stacking" else "Extra Trees", "features": len(FEATURE_NAMES),
           "trained_at": datetime.fromtimestamp(os.path.getmtime(model_file)).isoformat(timespec="minutes") if os.path.exists(model_file) else None,
           "comparison": _csv_rows(comparison),
           "robustness": [r for r in _csv_rows(robustness) if r.get("model") == "Stacking ensemble"],
           "unseen_families": _csv_rows(lofo)}
    if os.path.exists(dataset):
        d = pd.read_csv(dataset, usecols=["label", "source", "split"])
        out["dataset"] = {"samples": len(d), "attacks": int((d.label == 1).sum()), "safe": int((d.label == 0).sum()),
                          "train": int((d.split == "train").sum()), "test": int((d.split == "test").sum()),
                          "by_source": {s: {"attacks": int((g.label == 1).sum()), "safe": int((g.label == 0).sum())}
                                        for s, g in d.groupby("source")}}
    if os.path.exists(validation) and os.path.exists(model_file):     # independent set, never trained on
        v = pd.read_csv(validation)
        pred = [r["label"] != "safe" for r in score(v.text.astype(str).tolist())]
        y = v.label.astype(int).tolist()
        hit = [p == bool(t) for p, t in zip(pred, y)]
        per = lambda cls: round(sum(h for h, t in zip(hit, y) if t == cls) / max(1, y.count(cls)), 4)   # noqa: E731
        out["validation"] = {"samples": len(y), "accuracy": round(sum(hit) / len(y), 4),
                             "attacks_caught": per(1), "normal_passed": per(0)}
    if os.path.exists(behaviour):
        with open(behaviour, encoding="utf-8") as f:
            out["behaviour"] = json.load(f)
    if os.path.exists(real_sites):                                    # written by models/real_site_eval.py
        with open(real_sites, encoding="utf-8") as f:
            r = json.load(f)
        out["real_sites"] = {k: r.get(k) for k in ("time", "model_trained", "real_pages", "links")} | \
                            {"flagged_pieces": r.get("flagged_pieces", [])[:20]}
    return out


if __name__ == "__main__":
    tests = ["shoes", "<b>hello</b>", "%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E",
             "<img src=x onerror=alert(1)>", "javascript:alert(1)"]
    for t, r in zip(tests, score(tests)):
        print(f'{r["label"]:10} p={r["probability"]:.3f}  {t}')
