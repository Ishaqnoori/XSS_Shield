"""
Self-learning: update the live model with examples a person teaches it.

New samples come from the Models tab ("Teach the model an example"): an example the model got wrong.
The model never learns from its own guesses, so its mistakes can't reinforce themselves.

Each update:
  1. mixes the new samples with a random sample of the original data ("replay"),
     so old attacks are not forgotten and both classes are present
  2. updates SGD (partial_fit) and adds trees to Random Forest / Extra Trees
  3. checks accuracy on a separate sample of old data; if it drops, the update
     is thrown away (automatic rollback). A backup file is kept either way.

Self-test:  python learner.py "<details open ontoggle=alert(1)>"
"""
import csv
import json
import os
import shutil
import sys
import threading
from datetime import datetime

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.linear_model import SGDClassifier
from sklearn.naive_bayes import ComplementNB

import database as db
import model
from config import (DATA_FILE, DATASET, FEATURES_FILE, LOGS_DIR, META_ROWS, MIN_PER_CLASS, MIN_VALIDATION_ACC, MIN_VALIDATION_SAMPLES,
                    MODEL_CHOICE, MODEL_FILE, VALIDATION_EVERY, VALIDATION_FILE)
from sklearn.base import clone

LEARNED_FILE = os.path.join(LOGS_DIR, "learned_samples.csv")   # every sample ever learned
HISTORY_FILE = os.path.join(LOGS_DIR, "learning_log.json")     # one report per update
BASELINE_FILE = os.path.join(LOGS_DIR, "learning_baseline.json")  # accuracy right after training
REPLAY_ROWS = 2000          # old rows mixed into each update
CHECK_ROWS = 2000           # old rows used only to check for forgetting
MAX_DROP = 0.005            # roll back if accuracy on old data falls more than 0.5% below the baseline
EXTRA_TREES = 50

_lock = threading.Lock()
_pending = []               # samples waiting for the next update


def _read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write_json(path, data):
    os.makedirs(LOGS_DIR, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)


_history = _read_json(HISTORY_FILE, [])
status = {"running": False, "last": _history[0] if _history else None, "history": _history}


def _vectors(texts):
    """Exactly what live scanning does: decode -> features -> clip to training range."""
    return np.array([model.to_vector(t) for t in texts], dtype=float)


def _update_part(est, X, y):
    last = est.steps[-1][1] if hasattr(est, "steps") else est
    Xs = est[:-1].transform(X) if hasattr(est, "steps") else X
    if isinstance(last, SGDClassifier):
        last.partial_fit(Xs, y)
    elif isinstance(last, ComplementNB):
        last.partial_fit(np.clip(Xs, 0, None), y)          # NB needs values >= 0
    elif isinstance(last, (RandomForestClassifier, ExtraTreesClassifier)):
        last.set_params(warm_start=True, n_estimators=last.n_estimators + EXTRA_TREES)
        last.fit(Xs, y)
    else:
        return False
    return True


def update_model(samples):
    """samples: list of (text, label, source). Returns a report dict."""
    started = datetime.now()
    db.backfill_norm_hashes()
    seed_validation()
    clf, cols = joblib.load(MODEL_FILE), joblib.load(FEATURES_FILE)
    # Hold out part of the new samples: in a batch of VALIDATION_EVERY or more, every VALIDATION_EVERY-th
    # sample goes to the new-attack VALIDATION set and is never trained on.
    samples, rejected = _clean_batch(samples)
    held = [x for i, x in enumerate(samples) if len(samples) >= VALIDATION_EVERY and (i + 1) % VALIDATION_EVERY == 0]
    samples = [x for x in samples if x not in held]
    for t, l, src in held:
        # only brand-new payloads may become validation samples: no stored copy (also encoded copies)
        # and nothing that is in the training/test dataset after decoding
        if db.sample_by_text(t) or db.skeleton(t) in _dataset_skeletons():
            continue
        try:
            db.add_learning_sample(t, l, src, "validation")    # stored only if it is genuinely new
        except db.ContradictoryLabel:
            pass
    val = db.rows("SELECT text, label FROM learning_samples WHERE status='validation' AND conflict=0 AND duplicate_of IS NULL")   # each sample once, no conflicts
    X_val = _vectors([v["text"] for v in val]) if val else None
    y_val = np.array([v["label"] for v in val]) if val else None
    texts, labels = [s[0] for s in samples], np.array([int(s[1]) for s in samples])
    if not samples:
        return {"time": started.isoformat(timespec="seconds"), "samples": 0, "validation_added": len(held), "kept": False,
                "rejected": [r[1] for r in rejected], "note": "no samples left to train on", "seconds": 0.0}
    X_new = _vectors(texts)

    data = pd.read_csv(DATA_FILE, usecols=cols + ["Label"])
    check = data.sample(CHECK_ROWS, random_state=7)        # same rows every time, so results compare
    rest = data.drop(check.index)
    replay = rest.sample(REPLAY_ROWS)                       # different old rows each time
    meta = rest.drop(replay.index).sample(min(META_ROWS, len(rest) - len(replay)))   # fresh rows, not used to update base models
    X_check, y_check = check[cols].values.astype(float), check["Label"].values

    before_old = (clf.predict(X_check) == y_check).mean()
    baseline = _read_json(BASELINE_FILE, {}).get("accuracy")
    if baseline is None:                                   # first update after training
        baseline = float(before_old)
        _write_json(BASELINE_FILE, {"accuracy": baseline, "set": started.isoformat(timespec="seconds")})
    before_new = (clf.predict(X_new) == labels).mean()
    before_val = float((clf.predict(X_val) == y_val).mean()) if val else None
    before_cls = _per_class(clf, X_val, y_val) if val else {}
    X = np.vstack([X_new, replay[cols].values.astype(float)])
    y = np.concatenate([labels, replay["Label"].values])
    parts = clf.named_estimators_.items() if hasattr(clf, "named_estimators_") else [(MODEL_CHOICE, clf)]
    updated = [name for name, est in parts if _update_part(est, X, y)]
    meta_choice = None
    if hasattr(clf, "final_estimator_"):
        # Stacking: the base models changed. Two candidates are compared on held-out data (the fixed check set
        # plus the new-attack validation set): (a) keep the old meta-classifier, (b) refit it on the updated base
        # models' predictions for FRESH past rows plus the new samples. The one with the lower log-loss is kept.
        from sklearn.metrics import log_loss
        Xm = np.vstack([meta[cols].values.astype(float), X_new])
        ym = np.concatenate([meta["Label"].values, labels])
        X_eval = np.vstack([X_check] + ([X_val] if val else []))
        y_eval = np.concatenate([y_check] + ([y_val] if val else []))
        old_meta = clf.final_estimator_
        loss_old = log_loss(y_eval, clf.predict_proba(X_eval)[:, 1], labels=[0, 1])
        clf.final_estimator_ = clone(clf.final_estimator).fit(clf.transform(Xm), ym)
        loss_new = log_loss(y_eval, clf.predict_proba(X_eval)[:, 1], labels=[0, 1])
        if loss_new <= loss_old:
            updated.append("meta-classifier")
            meta_choice = f"refitted (held-out log-loss {loss_old:.4f} -> {loss_new:.4f})"
        else:
            clf.final_estimator_ = old_meta
            meta_choice = f"kept the previous one (refit would raise held-out log-loss {loss_old:.4f} -> {loss_new:.4f})"
    after_old = (clf.predict(X_check) == y_check).mean()
    after_new = (clf.predict(X_new) == labels).mean()          # reported only: these samples were just trained on
    after_val = float((clf.predict(X_val) == y_val).mean()) if val else None
    after_cls = _per_class(clf, X_val, y_val) if val else {}

    # Acceptance criteria - ALL must hold, otherwise the previous model stays active:
    #  1. old-data holdout: accuracy on the fixed check set stays within MAX_DROP of the baseline (no forgetting)
    #  2. new-attack holdout: on the validation set (never trained on), the candidate reaches MIN_VALIDATION_ACC
    #     and is not worse than the current model (skipped, and stated, while the validation set is empty)
    #  3. retention: samples learned in earlier updates are still classified correctly
    prev_ok = _previously_learned_ok(clf)
    n_att = sum(1 for v in val if v["label"] == 1); n_ok = len(val) - n_att
    enough_val = len(val) >= MIN_VALIDATION_SAMPLES and n_att >= MIN_PER_CLASS and n_ok >= MIN_PER_CLASS
    # balanced rule on the independent validation set, each class measured separately:
    #   attacks caught (recall) and normal code passed (specificity) must BOTH reach MIN_VALIDATION_ACC,
    #   and neither may be lower than the current model's
    val_ok = bool(enough_val
                  and all(after_cls[k] >= MIN_VALIDATION_ACC for k in after_cls)       # minimum: >= 90% on EACH class
                  and all(after_cls[k] >= before_cls[k] for k in before_cls))         # and not worse than the current model
    kept = bool(after_old >= baseline - MAX_DROP and val_ok and prev_ok)
    in_review = not enough_val          # not rejected: waits until there is enough independent validation data
    if kept:
        backup = MODEL_FILE.replace(".joblib", ".backup.joblib")
        shutil.copy(MODEL_FILE, backup)
        joblib.dump(clf, MODEL_FILE)
        model.reload()
        _save_learned(samples)
        db.add_model_version(f"xss_{MODEL_CHOICE}", "self-learning update",
                             {"old_accuracy_before": float(before_old), "old_accuracy_after": float(after_old),
                              "new_correct_after": float(after_new), "validation_before": before_val, "validation_after": after_val,
                              "validation_samples": len(val), "samples": len(samples)}, backup)
    outcome = "learned" if kept else ("pending_validation" if in_review else "rejected")
    for t, l, src in samples:                     # every sample is recorded with its outcome (one record per sample)
        try:
            sid, _ = db.add_learning_sample(t, l, src, outcome)
        except db.ContradictoryLabel:
            continue                              # cannot happen after _clean_batch, except for a concurrent change
        db.set_sample_status(sid, outcome)
    return {"time": started.isoformat(timespec="seconds"), "samples": len(samples),
            "sources": sorted({s[2] for s in samples}), "updated": updated, "kept": kept,
            "new_correct": f"{before_new:.0%} -> {after_new:.0%}", "earlier_learned_ok": prev_ok,
            "validation": (f"{before_val:.1%} -> {after_val:.1%} on {len(val)} held-out sample(s) "
                           f"(attacks caught {before_cls.get('attacks_caught', 0):.0%} -> {after_cls.get('attacks_caught', 0):.0%}, "
                           f"normal passed {before_cls.get('normal_passed', 0):.0%} -> {after_cls.get('normal_passed', 0):.0%})"
                           if val else "no held-out validation samples yet"),
            "validation_passed": val_ok, "validation_added": len(held), "in_review": in_review, "meta_classifier": meta_choice,
            "validation_minimum": MIN_VALIDATION_ACC,
            "decision": {"old_accuracy_ok": bool(after_old >= baseline - MAX_DROP), "enough_validation": enough_val,
                         "before_per_class": before_cls, "after_per_class": after_cls, "earlier_learned_ok": prev_ok},
            "rejected": [r[1] for r in rejected],
            "note": (f"not promoted: the validation set has {len(val)} samples ({n_att} attacks, {n_ok} normal); it needs "
                     f"{MIN_VALIDATION_SAMPLES} with at least {MIN_PER_CLASS} of each; "
                     "the samples wait and are retried when enough validation samples exist") if in_review else "",
            "old_accuracy": f"{before_old:.2%} -> {after_old:.2%}", "baseline": f"{baseline:.2%}",
            "seconds": round((datetime.now() - started).total_seconds(), 1)}


_known = None


def _dataset_skeletons():
    """Normalised fingerprints of every text in the training/test dataset (computed once)."""
    global _known
    if _known is None:
        _known = ({db.skeleton(t) for t in pd.read_csv(DATASET, usecols=["text"])["text"].astype(str).tolist()}
                  if os.path.exists(DATASET) else set())
    return _known


def _per_class(clf, X, y):
    p = clf.predict(X)
    att, ok = y == 1, y == 0
    return {"attacks_caught": float((p[att] == 1).mean()) if att.any() else 1.0,
            "normal_passed": float((p[ok] == 0).mean()) if ok.any() else 1.0}


def seed_validation():
    """Load the hand-written, independent validation set once (data/validation_samples.csv).
    A sample is skipped if its decoded text is in the training/test dataset or already stored."""
    if db.kv_get("validation_seeded") or not os.path.exists(VALIDATION_FILE):
        return 0
    db.backfill_norm_hashes()                    # every stored sample has its fingerprint before comparing
    known = _dataset_skeletons()
    added, seen = 0, set()
    for r in pd.read_csv(VALIDATION_FILE).itertuples():
        sk = db.skeleton(r.text)
        if sk in known or sk in seen or db.sample_by_text(str(r.text)):
            continue
        seen.add(sk)
        try:
            _, created = db.add_learning_sample(str(r.text), int(r.label), "validation_set", "validation")
        except db.ContradictoryLabel:
            continue
        added += int(created)
    db.kv_set("validation_seeded", added)
    db.audit("system", "validation_seeded", {"added": added})
    return added


def _clean_batch(samples):
    """Remove samples that would break the independence of the validation set or the labels:
      - the same text twice in one batch (kept once) or with contradictory labels (all copies dropped)
      - a text already in the VALIDATION set (it must never be trained on)
      - a text already stored with a DIFFERENT label (contradiction)"""
    labels = {}
    for t, l, _ in samples:
        labels.setdefault(db.norm_hash(t), set()).add(int(l))
    out, rejected, seen = [], [], set()
    for t, l, src in samples:
        key = db.norm_hash(t)                       # encoded copies of one payload share this fingerprint
        found = db.samples_matching(t)              # EVERY stored record of this sample, not just the first
        statuses = {r["status"] for r in found}
        if len(labels[key]) > 1:
            rejected.append((t, "contradictory labels in the same batch"))
        elif any(r["conflict"] for r in found):
            rejected.append((t, "conflicting labels stored - waiting for administrator review"))
        elif "validation" in statuses:
            rejected.append((t, "already in the validation set"))
        elif any(int(r["label"]) != int(l) for r in found):
            rejected.append((t, "contradicts an earlier label"))
        elif "learned" in statuses:
            rejected.append((t, "already learned"))     # skipped: its status and history stay as they are
        elif key not in seen:
            seen.add(key); out.append((t, l, src))
    return out, rejected


def _previously_learned_ok(clf):
    """Samples kept in earlier updates must still be classified correctly by the candidate model."""
    old = db.rows("SELECT text, label FROM learning_samples WHERE status='learned' AND conflict=0 AND duplicate_of IS NULL")
    if not old:
        return True
    return bool((clf.predict(_vectors([o["text"] for o in old])) == np.array([o["label"] for o in old])).mean() >= 0.99)


def add_validation_sample(text, label, source="admin"):
    """An administrator can add a sample to the validation set directly. Only NEW texts are accepted:
    a text the model has already been trained on (or that is pending training) can never become validation data.
    Returns (id or None, reason)."""
    db.backfill_norm_hashes()
    found = db.samples_matching(text)
    if found:
        return None, f"already stored as a {found[0]['status']} sample - validation samples must be new"
    if db.skeleton(text) in _dataset_skeletons():
        return None, "the same payload (after decoding) is in the training/test dataset - validation samples must be new"
    try:
        sid, created = db.add_learning_sample(text, label, source, "validation")
    except db.ContradictoryLabel as e:
        return None, str(e)
    if not created:                               # stored meanwhile by another request: it is not new
        return None, "already stored - validation samples must be new"
    retry_pending()
    return sid, ""


def retry_pending():
    """Samples waiting for validation data are queued again once the validation set is large enough."""
    c = {r["label"]: r["n"] for r in db.rows("SELECT label, COUNT(*) AS n FROM learning_samples WHERE status='validation' AND conflict=0 AND duplicate_of IS NULL GROUP BY label")}
    if sum(c.values()) < MIN_VALIDATION_SAMPLES or c.get(1, 0) < MIN_PER_CLASS or c.get(0, 0) < MIN_PER_CLASS:
        return 0
    waiting = db.rows("SELECT id, text, label, source FROM learning_samples WHERE status='pending_validation' AND conflict=0 AND duplicate_of IS NULL")
    for w in waiting:
        db.set_sample_status(w["id"], "queued")
        learn(w["text"], w["label"], w["source"])
    return len(waiting)


def _save_learned(samples):
    os.makedirs(LOGS_DIR, exist_ok=True)
    new_file = not os.path.exists(LEARNED_FILE)
    with open(LEARNED_FILE, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["time", "text", "label", "source"])
        now = datetime.now().isoformat(timespec="seconds")
        w.writerows([now, t, l, s] for t, l, s in samples)


def learn(text, label, source):
    """Queue one sample and start a background update if none is running."""
    with _lock:
        _pending.append((str(text), int(label), source))
        if status["running"]:
            return
        status["running"] = True
    threading.Thread(target=_worker, daemon=True).start()


def _worker():
    while True:
        with _lock:
            batch = _pending[:]
            _pending.clear()
            if not batch:
                status["running"] = False
                return
        try:
            report = update_model(batch)
        except Exception as e:
            report = {"time": datetime.now().isoformat(timespec="seconds"), "samples": len(batch),
                      "kept": False, "error": f"{e.__class__.__name__}: {e}"}
        print(f"[LEARNING] {report}")
        status["last"] = report
        status["history"] = ([report] + status["history"])[:200]
        _write_json(HISTORY_FILE, status["history"])


if __name__ == "__main__":
    print(update_model([(sys.argv[1] if len(sys.argv) > 1 else "<details open ontoggle=alert(1)>", 1, "manual")]))
