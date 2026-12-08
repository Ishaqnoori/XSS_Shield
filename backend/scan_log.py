"""
Keep a history of every scan in logs/scan_log.json (newest first).
Scans that find an attack are also printed as an ADMIN ALERT in the console.

Self-test:  python scan_log.py
"""
import json
import os
import threading
from datetime import datetime

from config import LOGS_DIR, SCAN_LOG

_lock = threading.Lock()
MAX_ENTRIES = 500


def read():
    try:
        with open(SCAN_LOG, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return []


def add(url, risk, findings_count):
    entry = {"time": datetime.now().isoformat(timespec="seconds"), "url": url,
             "attack": findings_count > 0, "level": risk["level"], "score": risk["score"],
             "findings": findings_count}
    with _lock:
        log = [entry] + read()
        os.makedirs(LOGS_DIR, exist_ok=True)
        with open(SCAN_LOG, "w", encoding="utf-8") as f:
            json.dump(log[:MAX_ENTRIES], f, indent=1)
    if entry["attack"]:
        print(f"[ADMIN ALERT] {entry['level']} XSS ({entry['score']}/100) on {url} - {findings_count} finding(s)")
    return entry


if __name__ == "__main__":
    add("http://example.test/?q=<script>", {"level": "High", "score": 70}, 1)
    print(read()[:1])
