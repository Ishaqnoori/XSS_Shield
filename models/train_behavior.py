"""
Trains the Attacker Watch behaviour model (Isolation Forest) and measures it honestly.

Traffic is SIMULATED (stated clearly in the report): a new site has too few real visitors to train on.
  normal visitors      browse pages, search with ordinary words, add reviews, a few 404s;
                       includes heavy users with many requests
  attackers (test only, never used for training):
    scanner            very fast crawling of many paths, many 404s, sensitive paths
    stealth_scout      normal browser User-Agent, many different paths quickly, some sensitive paths
    slow_tester        normal browser, a few seconds apart, test inputs on the search box
    browse_then_probe  normal browsing first, then test inputs and sensitive paths

The model is trained ONLY on normal sessions (features at every request, exactly as live scoring
sees them). Three separate sets of simulated traffic are used:
  train       70% of the normal sessions                          -> fits the Isolation Forest
  validation  15% of normal + a separate set of attackers         -> picks the alarm threshold: the most
                                                                     attackers caught while at most
                                                                     MAX_FALSE_ALARMS of normal visitors are flagged
  test        the other 15% of normal + new attackers             -> the numbers reported (never used to choose anything)
Normal visitors sometimes type special characters too (men's shoes), so a single odd input is not enough.

Run:  cd models && python train_behavior.py
Writes: models/behavior_model.joblib, models/behavior_model_metadata.json, data/behavior_training.csv
"""
import json
import os
import random
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "backend"))
from behavior_features import FEATURES, session_features, vector   # noqa: E402
from config import BEHAVIOUR_META, BEHAVIOUR_MODEL                   # noqa: E402

SEED = 42
MAX_FALSE_ALARMS = 0.02    # at most this share of normal visitors may be flagged (chosen on validation traffic)
MIN_REQUESTS = 3           # a session must have at least this many requests
rng = random.Random(SEED)
PAGES = ["/", "/shop", "/reviews", "/safe", "/cart", "/about", "/contact"] + [f"/product/{i}" for i in range(1, 40)]
WORDS = ["phone", "phone case", "charger", "earbuds", "laptop bag", "usb cable", "watch", "shoes", "red shoes", "gift",
         "men's shoes", "kids' watch", "women's bag"]          # real searches contain apostrophes too
TESTS = ["'\"><", "<b>x</b>", "%3Cb%3E", "<i>t</i>", "\"onmouseover=", "'--", "<svg>", "&#60;b&#62;", "\\x3cb\\x3e", "javascript:"]
SENS = ["/admin", "/.git/config", "/wp-login.php", "/robots.txt", "/backup.zip", "/.env", "/phpmyadmin", "/config.php"]


def ev(t, path, params=(), status=200, method="GET"):
    return {"ts": t, "path": path, "params": list(params), "status": status, "method": method}


def normal_session(t0):
    t, out = t0, []
    heavy = rng.random() < 0.15
    for _ in range(rng.randint(15, 45) if heavy else rng.randint(3, 25)):
        t += rng.uniform(3, 12) if heavy else rng.uniform(2, 45)
        r = rng.random()
        if r < 0.25:
            out.append(ev(t, rng.choice(["/", "/safe"]), [("q", rng.choice(WORDS))]))
        elif r < 0.30:
            out.append(ev(t, "/reviews", [], 200, "POST"))
        elif r < 0.33:
            out.append(ev(t, f"/product/{rng.randint(900, 999)}", [], 404))
        else:
            out.append(ev(t, rng.choice(PAGES)))
    return out


def attack_session(kind, t0):
    t, out = t0, []
    if kind == "scanner":
        for _ in range(rng.randint(60, 150)):
            t += rng.uniform(0.1, 0.5)
            p = rng.choice(SENS) if rng.random() < 0.2 else f"/{rng.choice(['old', 'test', 'dev', 'api', 'tmp'])}{rng.randint(1, 99)}"
            out.append(ev(t, p, [], 404 if rng.random() < 0.6 else 200))
    elif kind == "stealth_scout":
        for _ in range(rng.randint(25, 40)):
            t += rng.uniform(1, 3)
            p = rng.choice(SENS) if rng.random() < 0.15 else rng.choice(PAGES + [f"/p{rng.randint(1, 500)}"])
            out.append(ev(t, p, [], 404 if p.startswith("/p") or p in SENS else 200))
    elif kind == "slow_tester":
        for _ in range(rng.randint(10, 15)):
            t += rng.uniform(5, 20)
            out.append(ev(t, "/", [("q", rng.choice(TESTS) + str(rng.randint(0, 9)))]))
    else:   # browse_then_probe
        out = normal_session(t0)[:rng.randint(3, 8)]
        t = out[-1]["ts"] if out else t0
        for _ in range(rng.randint(8, 14)):
            t += rng.uniform(2, 10)
            out.append(ev(t, rng.choice(SENS), [], 404) if rng.random() < 0.3 else ev(t, "/", [("q", rng.choice(TESTS))]))
    return out


def snapshots(session):
    return [vector(session_features(session[:i + 1], session[i]["ts"])) for i in range(len(session))]


KINDS = ("scanner", "stealth_scout", "slow_tester", "browse_then_probe")


def flagged(scores, threshold):
    """Same rule as live scoring: unusual on 2 CONSECUTIVE requests, after MIN_REQUESTS requests.
    Returns the number of requests it took, or None."""
    low = scores < threshold
    return next((i + 1 for i in range(1, len(low)) if i + 1 >= MIN_REQUESTS and low[i] and low[i - 1]), None)


def evaluate(scored, threshold):
    """scored: {traffic: [per-session score arrays]} -> one result row per kind of traffic."""
    rows = []
    for traffic, sessions in scored.items():
        hits = [n for n in (flagged(s, threshold) for s in sessions) if n]
        rows.append({"traffic": traffic, "sessions": len(sessions), "flagged": len(hits), "rate": round(len(hits) / len(sessions), 4),
                     "median_requests_to_flag": float(np.median(hits)) if hits and traffic.startswith("attacker") else None})
    return rows


def main():
    normal = [normal_session(rng.uniform(0, 1e6)) for _ in range(1500)]
    rng.shuffle(normal)
    a, b = int(len(normal) * 0.7), int(len(normal) * 0.85)
    train_n, val_n, test_n = normal[:a], normal[a:b], normal[b:]
    val_attacks, attacks = ({k: [attack_session(k, rng.uniform(0, 1e6)) for _ in range(150)] for k in KINDS} for _ in range(2))
    X = np.array([s for sess in train_n for s in snapshots(sess)])
    model = IsolationForest(n_estimators=300, random_state=SEED).fit(X)

    def score_all(normal_sessions, attack_sets):
        out = {"normal visitors (held out)": [model.score_samples(np.array(snapshots(s))) for s in normal_sessions]}
        return out | {f"attacker: {k}": [model.score_samples(np.array(snapshots(s))) for s in ss] for k, ss in attack_sets.items()}

    # threshold: the most attackers caught on VALIDATION traffic with at most MAX_FALSE_ALARMS normal visitors flagged
    val = score_all(val_n, val_attacks)
    candidates = np.quantile(np.concatenate(val["normal visitors (held out)"]), np.linspace(0.001, 0.2, 120))
    best = None
    for t in candidates:
        rows = evaluate(val, t)
        if rows[0]["rate"] <= MAX_FALSE_ALARMS:
            caught = min(r["rate"] for r in rows[1:])            # the WEAKEST attacker type decides
            if best is None or caught > best[0]:
                best = (caught, t)
    threshold = float(best[1])
    model.offset_ = threshold                                  # live predict(): -1 when score_samples < threshold
    results = evaluate(score_all(test_n, attacks), threshold)

    rows = [dict(zip(FEATURES, s)) | {"label": 0, "kind": "normal", "split": "train"} for sess in train_n for s in snapshots(sess)]
    rows += [dict(zip(FEATURES, s)) | {"label": 0, "kind": "normal", "split": "test"} for sess in test_n for s in snapshots(sess)]
    rows += [dict(zip(FEATURES, s)) | {"label": 1, "kind": k, "split": "test"} for k, ss in attacks.items() for sess in ss for s in snapshots(sess)]
    pd.DataFrame(rows).to_csv(os.path.join(HERE, "..", "data", "behavior_training.csv"), index=False)
    joblib.dump(model, BEHAVIOUR_MODEL)
    meta = {"model": "IsolationForest", "n_estimators": 300, "threshold": round(threshold, 4), "max_false_alarms": MAX_FALSE_ALARMS,
            "min_requests": MIN_REQUESTS, "consecutive": 2, "seed": SEED, "features": FEATURES, "traffic": "simulated",
            "train_sessions_normal": len(train_n), "validation_sessions": len(val_n) + 150 * len(KINDS),
            "train_snapshots": int(len(X)), "evaluation": results,
            "note": "the threshold is chosen on separate validation traffic; the evaluation is on test traffic never used for "
                    "any choice. A session is flagged only when unusual on 2 consecutive requests."}
    with open(BEHAVIOUR_META, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1)
    try:
        import database as db
        db.add_model_version("behaviour_iforest", "trained", {"evaluation": results})
    except Exception:
        pass
    print(f"trained on {len(X):,} snapshots from {len(train_n)} normal sessions (simulated traffic); "
          f"threshold {threshold:.4f} chosen on validation traffic")
    for r in results:
        m = f"   median requests until flagged {r['median_requests_to_flag']}" if r["median_requests_to_flag"] else ""
        print(f"  {r['traffic']:32} flagged {r['flagged']:>4}/{r['sessions']}  ({r['rate']:.1%}){m}")


if __name__ == "__main__":
    main()
