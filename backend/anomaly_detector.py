"""
Behavioural anomaly detection (Isolation Forest) for Attacker Watch.

The model is trained ONLY on normal traffic (models/train_behavior.py) and gives each visitor
session an anomaly score: higher = more unusual. It complements the rules - it never decides on
its own that a visitor is attacking. An unusual visitor is reported as "unusual behaviour"; only
real XSS evidence makes a visitor "Attacking".
"""
import json
import os

import joblib

from behavior_features import FEATURES, vector
from config import BEHAVIOUR_META, BEHAVIOUR_MODEL

_model = None


def available():
    return os.path.exists(BEHAVIOUR_MODEL)


def _load():
    global _model
    if _model is None and available():
        _model = joblib.load(BEHAVIOUR_MODEL)
    return _model


def score(features):
    """Returns {"score": float, "anomalous": bool} or None if no model is trained yet."""
    m = _load()
    if m is None:
        return None
    x = [vector(features)]
    return {"score": round(float(-m.decision_function(x)[0]), 4), "anomalous": bool(m.predict(x)[0] == -1)}


def metadata():
    if os.path.exists(BEHAVIOUR_META):
        with open(BEHAVIOUR_META, encoding="utf-8") as f:
            return json.load(f)
    return {"features": FEATURES, "trained": False}
