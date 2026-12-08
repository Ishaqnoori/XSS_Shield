"""All settings in one place. Change values here, not inside other files."""
import os
import socket
import sys

# ---- process setup (every backend module imports this file) ----
# 1. Scanned URLs and payloads can hold any Unicode character; a Windows console or a redirected
#    output (cp1252) must never crash a scan with UnicodeEncodeError when they are printed.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="backslashreplace")
# 2. Windows resolves "localhost" to ::1 first, but the local servers listen on IPv4 only, so every
#    request waited ~2 s for the IPv6 attempt to fail. Try IPv4 first for localhost only.
_getaddrinfo = socket.getaddrinfo
def _ipv4_first(host, *args, **kwargs):  # noqa: E302
    infos = _getaddrinfo(host, *args, **kwargs)
    return sorted(infos, key=lambda i: i[0] != socket.AF_INET) if host == "localhost" else infos
if socket.getaddrinfo.__name__ != "_ipv4_first":  # noqa: E305  (config may be reloaded by tests)
    socket.getaddrinfo = _ipv4_first

ROOT       = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
MODELS_DIR = os.path.join(ROOT, "models")
LOGS_DIR   = os.path.join(ROOT, "logs")
DATASET    = os.path.join(ROOT, "data", "xss_shield_dataset.csv")   # the one dataset file
DATA_FILE  = os.path.join(MODELS_DIR, "replay_features.csv")       # training features, replayed by self-learning

# Deployed classifier: "stacking" (stacking ensemble) or "extra_trees" (Extra Trees alone).
# models/train.py saves both; models/evaluation_report.py compares them on every test subset.
MODEL_CHOICE  = "stacking"
MODEL_FILE    = os.path.join(MODELS_DIR, "extra_trees_model.joblib" if MODEL_CHOICE == "extra_trees" else "stacking_model.joblib")
FEATURES_FILE = os.path.join(MODELS_DIR, "feature_cols.joblib")   # column order the model expects
CAPS_FILE     = os.path.join(MODELS_DIR, "feature_caps.joblib")   # max value of each feature in training
SCAN_LOG      = os.path.join(LOGS_DIR, "scan_log.json")

ATTACK_THRESHOLD    = 0.50   # probability at or above this = XSS
CONFIDENT_THRESHOLD = 0.70   # below this the result is marked "uncertain"

FETCH_TIMEOUT   = 15           # seconds
FETCH_MAX_BYTES = 3_000_000    # stop reading pages larger than 3 MB
MAX_SEGMENTS    = 400          # stop after this many pieces per page

API_PORT = 5000

# ---- passive monitoring ----
MONITOR_DIR       = os.path.join(LOGS_DIR, "monitor")          # latest.json + one file per day
DISCLOSURE_FILE   = os.path.join(LOGS_DIR, "disclosures.json")
OUTBOX_DIR        = os.path.join(LOGS_DIR, "outbox")           # approved reports, ready to send
TRANCO_FILE       = os.path.join(ROOT, "data", "tranco_top1m.csv")
TRANCO_URL        = "https://tranco-list.eu/top-1m.csv.zip"
EXTRA_SITES_FILE  = os.path.join(ROOT, "data", "sites.txt")
MONITOR_MAX_SITES = 1000
MONITOR_WORKERS   = 10          # sites checked at the same time
MONITOR_EVERY_H   = 24
# Government sites, and sites with no published contact, are reported to CERT-In.
# Check the current reporting address on https://www.cert-in.org.in/ before sending.
CERT_IN_CONTACT   = "CERT-In (Indian Computer Emergency Response Team), https://www.cert-in.org.in/"
GOV_SUFFIXES      = (".gov.in", ".nic.in")

MONITOR_ENABLED     = True       # run the passive monitor every 24 h in the background

# ---- scanner safety (SSRF protection, see url_guard.py) ----
# Addresses on THIS laptop that may be scanned: OWASP Juice Shop (3000) and DVWA in Docker (4280), if you
# run them. Everything else on a private network stays blocked.
SCAN_ALLOWLIST     = {"localhost:3000", "127.0.0.1:3000", "localhost:4280", "127.0.0.1:4280"}
MAX_REDIRECTS      = 5

# ---- persistence, authentication and behaviour model ----
DB_FILE            = os.path.join(LOGS_DIR, "xss_shield.db")
SALT_FILE          = os.path.join(LOGS_DIR, "salt.key")          # for hashing visitor IP addresses
API_HOST           = "127.0.0.1"                                   # listen on this computer only
ALLOWED_ORIGINS    = {"http://127.0.0.1:5000", "http://localhost:5000"}
BEHAVIOUR_MODEL    = os.path.join(MODELS_DIR, "behavior_model.joblib")
BEHAVIOUR_META     = os.path.join(MODELS_DIR, "behavior_model_metadata.json")
MONITOR_RETRIES    = 2                                             # retries for timeouts / connection errors

# ---- monitoring region and adaptive schedule ----
MONITOR_REGION      = "IN"        # "IN" = Indian domains only, "GLOBAL" = any domain from the Tranco list
REGION_SUFFIXES     = {"IN": (".in",), "GLOBAL": ("",)}
INTERVAL_NORMAL_H   = 24          # well-protected sites
INTERVAL_ELEVATED_H = 6           # grade D/F or a possible XSS risk
INTERVAL_HOURLY_H   = 1           # temporary hourly rechecks right after a weakening change ...
HOURLY_FOR_H        = 6           # ... for this many hours
# ---- self-learning validation ----
VALIDATION_EVERY    = 3           # in a batch of 3+ proven samples, every 3rd goes to the new-attack validation set
MIN_VALIDATION_ACC  = 0.90        # candidate must reach this on the new-attack validation set
MIN_VALIDATION_SAMPLES = 20       # no model is promoted until the validation set has at least this many samples ...
MIN_PER_CLASS       = 10          # ... including at least this many attacks AND this many normal samples
VALIDATION_FILE     = os.path.join(ROOT, "data", "validation_samples.csv")   # hand-written, independent of the dataset
META_ROWS           = 2000        # fresh past rows used to refit the stacking meta-classifier

# ---- Attacker Watch ----
WATCH_POLL_S       = 3            # seconds between reads of each followed access log
MAX_UPLOAD_LINES   = 50_000       # access-log lines accepted in one upload
