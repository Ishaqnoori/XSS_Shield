"""
Behaviour features of one visitor session (the requests of one visitor in the last 10 minutes).
The SAME function is used to train the behaviour model and to score live visitors.

  requests_1m, requests_5m     how many requests in the last 1 / 5 minutes
  unique_paths_2m              different pages in the last 2 minutes
  unique_parameters            different query-parameter names
  not_found_ratio              share of 404 answers
  sensitive_path_count         requests for /admin, /.git, /wp-login, robots.txt ...
  parameter_variation          different values sent to parameters
  suspicious_input_count       inputs with special characters or encoding (', ", <, >, %3C ...)
  method_diversity             different HTTP methods used
  path_entropy                 how spread out the requested paths are (Shannon entropy, bits)
  suspicious_ratio             share of inputs with special characters (one odd search is normal, many are not)
  max_tests_one_param          most different special-character inputs sent to ONE parameter (probing a field)
  sensitive_ratio              share of requests for sensitive paths
"""
import math
import re
from collections import Counter

FEATURES = ["requests_1m", "requests_5m", "unique_paths_2m", "unique_parameters", "not_found_ratio",
            "sensitive_path_count", "parameter_variation", "suspicious_input_count", "method_diversity", "path_entropy",
            "suspicious_ratio", "max_tests_one_param", "sensitive_ratio"]
SENSITIVE = re.compile(r"^/(admin|wp-admin|wp-login|phpmyadmin|\.git|\.env|config|backup|server-status|robots\.txt)", re.I)
TEST_CHARS = re.compile(r"[<>\"'`]|%3c|%3e|%22|%27|&#|\\x[0-9a-f]{2}|\\u00", re.I)


def session_features(events, now_ts):
    """events: parsed requests of one visitor (dicts with ts, path, params, status, method)."""
    w = [e for e in events if now_ts - e["ts"] <= 600]
    if not w:
        return dict.fromkeys(FEATURES, 0.0)
    paths = [e["path"] for e in w]
    counts = Counter(paths)
    n = len(paths)
    pairs = [(k, v) for e in w for k, v in e["params"] if v]
    values = [v for _, v in pairs]
    tests = [(k, v) for k, v in pairs if TEST_CHARS.search(v)]
    sensitive = sum(bool(SENSITIVE.search(p)) for p in paths)
    per_param = Counter(k for k, _ in set(tests))
    return {
        "requests_1m": float(sum(now_ts - e["ts"] <= 60 for e in w)),
        "requests_5m": float(sum(now_ts - e["ts"] <= 300 for e in w)),
        "unique_paths_2m": float(len({e["path"] for e in w if now_ts - e["ts"] <= 120})),
        "unique_parameters": float(len({k for e in w for k, _ in e["params"]})),
        "not_found_ratio": round(sum(e["status"] == 404 for e in w) / n, 4),
        "sensitive_path_count": float(sensitive),
        "parameter_variation": float(len(set(values))),
        "suspicious_input_count": float(len(tests)),
        "method_diversity": float(len({e.get("method", "GET") for e in w})),
        "path_entropy": round(-sum(c / n * math.log2(c / n) for c in counts.values()), 4),
        "suspicious_ratio": round(len(tests) / len(values), 4) if values else 0.0,
        "max_tests_one_param": float(max(per_param.values(), default=0)),
        "sensitive_ratio": round(sensitive / n, 4),
    }


def vector(features):
    return [features[k] for k in FEATURES]
