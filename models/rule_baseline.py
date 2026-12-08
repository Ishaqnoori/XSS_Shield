"""
Is machine learning really needed? Compare XSS Shield with a simple RULE-ONLY filter.

The rule filter flags text that (after the same decoding) contains <script, any on...= event
handler, javascript:, or a call to alert/prompt/confirm/eval - the kind of rule a basic filter uses.
Both are tested on: the held-out test set, the same set re-encoded, and real website code.

Run:  cd models && python rule_baseline.py           (writes rule_baseline_results.csv)
"""
import os
import random
import re
import sys
import warnings

import joblib
import numpy as np
import pandas as pd

warnings.filterwarnings("ignore")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "backend")); sys.path.insert(0, HERE)
from config import DATASET, MODEL_FILE   # noqa: E402
from decoder import try_decode           # noqa: E402
import train as T                        # noqa: E402

RULE = re.compile(r"<\s*script|\bon[a-z]{3,}\s*=|javascript\s*:|\b(alert|prompt|confirm|eval)\s*\(", re.I)
NAIVE = re.compile(r"<\s*script|\bon(error|load|click|mouseover)\s*=|javascript\s*:", re.I)   # no decoding


def rule(texts, decode=True):
    return np.array([int(bool(RULE.search(try_decode(t) if decode else t))) for t in texts])


def naive(texts):
    return np.array([int(bool(NAIVE.search(t))) for t in texts])


def row(test, method, y, p):
    m = T.metrics(y, p)
    print(f"  {test:28} {method:34} acc {m['accuracy']:.2%}  recall {m['recall']:.2%}  false alarms {m['false_alarm_rate']:.2%}")
    return {"test": test, "method": method, **m}


def main():
    df = pd.read_csv(DATASET); te = df[df.split == "test"].reset_index(drop=True)
    model = joblib.load(MODEL_FILE)
    rng = random.Random(7)
    enc = [T.ENCODERS[rng.choice(list(T.ENCODERS))](t) for t in te.text]
    site = te[te.source == "real_site_code"]
    sets = [("Held-out test", te.text.tolist(), te.label.values), ("Re-encoded test", enc, te.label.values),
            ("Real website code", site.text.tolist(), site.label.values)]
    rows = []
    for name, texts, y in sets:
        X, g = T.featurize(texts)
        rows.append(row(name, "Simple rule filter (no decoding)", y, naive(texts)))
        rows.append(row(name, "Rule filter + XSS Shield decoder", y, rule(texts)))
        rows.append(row(name, "XSS Shield (decoder + ML ensemble)", y, T.system_predict(model, X, g)[0]))
    pd.DataFrame(rows).to_csv(os.path.join(HERE, "rule_baseline_results.csv"), index=False)


if __name__ == "__main__":
    main()
