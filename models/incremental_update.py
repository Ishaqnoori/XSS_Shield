"""
Teach the model many new examples at once from a CSV file.

Usage:  python incremental_update.py new_samples.csv
        (CSV columns: text,label   — label 1 = XSS attack, 0 = safe)

The same learning code runs automatically from the website (backend/learner.py):
it mixes in old data so nothing is forgotten, and rolls back if accuracy drops.
"""
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from learner import update_model   # noqa: E402

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    rows = pd.read_csv(sys.argv[1])
    if not {"text", "label"} <= set(rows.columns):
        sys.exit("CSV must have columns: text,label")
    report = update_model([(t, int(l), "csv") for t, l in zip(rows["text"].astype(str), rows["label"])])
    for k, v in report.items():
        print(f"{k:13} {v}")
    print("\nSaved." if report["kept"] else "\nNot saved: accuracy on old data dropped, so the update was rolled back.")
