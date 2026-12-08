"""
Real-website evaluation: how the deployed model behaves on REAL websites, instead of test cases.

  Part 1 - real pages   Every site (data/sites.txt plus the top Indian sites of the Tranco list, if it
                        is downloaded) is visited ONCE, exactly like a normal visitor. The page is cut
                        into pieces and judged by the same code as the scanner (backend/detector.py).
                        Nothing else is sent: no test input, no payload. Popular sites are expected to
                        be clean, so every piece the model flags is logged with its code, for a person
                        to review (a false alarm - or a real finding).
  Part 2 - links        Attack links are made by putting held-out attack samples of the dataset into a
                        real site's search parameter, plus the same number of ordinary searches. They are
                        checked WITHOUT being opened (only the address is analysed), so detection is
                        measured without sending anything to anyone.

Run:    cd models && python real_site_eval.py              (about 150 sites, needs internet)
        cd models && python real_site_eval.py --sites 300
        cd models && python real_site_eval.py --skip 150     (the NEXT 150 sites: a fresh set never used to tune anything)
Writes: logs/real_site_eval.json   summary, every flagged piece, link results
        logs/real_site_eval.csv    one row per website
"""
import csv
import json
import os
import random
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import quote

import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "backend"))
import detector                                         # noqa: E402
import model                                            # noqa: E402
import monitor                                          # noqa: E402
from config import DATASET, LOGS_DIR, MONITOR_WORKERS   # noqa: E402
from fetcher import FetchError, fetch_page              # noqa: E402

OUT_JSON = os.path.join(LOGS_DIR, "real_site_eval.json")
OUT_CSV = os.path.join(LOGS_DIR, "real_site_eval.csv")
LINK_BASE = "https://www.wikipedia.org/search-redirect.php?search="     # a real search URL - never opened
LINKS_PER_CLASS = 500


def visit(url):
    """One normal page visit (time limit, size limit, SSRF guard - the scanner's own fetcher)."""
    t = time.perf_counter()
    try:
        return url, fetch_page(url), None, round((time.perf_counter() - t) * 1000)
    except FetchError as e:
        return url, None, str(e), round((time.perf_counter() - t) * 1000)


def judge(url, page):
    t = time.perf_counter()
    pieces, scores = detector.analyse(url, page["html"])
    ms = round((time.perf_counter() - t) * 1000)
    flagged = [{"site": url, "where": p["where"], "label": s["label"], "probability": round(s["probability"], 4),
                "code": p["text"][:300]} for p, s in zip(pieces, scores) if s["label"] != "safe"]
    return pieces, flagged, ms


def real_pages(n_sites, skip=0):
    sites = list(monitor.site_sources(max_sites=skip + n_sites))[skip:]
    print(f"[1/2] Visiting {len(sites)} real websites (one normal request each, {MONITOR_WORKERS} at a time)...")
    rows, flagged_all = [], []
    with ThreadPoolExecutor(MONITOR_WORKERS) as pool:
        for url, page, error, fetch_ms in pool.map(visit, sites):
            row = {"site": url, "reached": page is not None, "error": error or "", "fetch_ms": fetch_ms}
            if page:
                pieces, flagged, ms = judge(page["final_url"], page)
                attacks = [f for f in flagged if f["label"] == "malicious"]
                row |= {"segments": len(pieces), "malicious": len(attacks), "uncertain": len(flagged) - len(attacks),
                        "verdict": "XSS found" if attacks else "clean", "detect_ms": ms}
                flagged_all += flagged
            rows.append(row)
            mark = row.get("verdict", "could not open")
            print(f"      {mark:14} {url}" + (f"  ({row['malicious']} flagged)" if row.get("malicious") else ""))
    reached = [r for r in rows if r["reached"]]
    clean = [r for r in reached if r["verdict"] == "clean"]
    segments = sum(r["segments"] for r in reached)
    summary = {
        "sites": len(rows), "reached": len(reached), "could_not_open": len(rows) - len(reached),
        "clean": len(clean), "flagged_sites": len(reached) - len(clean),
        "clean_rate": round(len(clean) / len(reached), 4) if reached else None,
        "segments_checked": segments,
        "segments_flagged": sum(r["malicious"] for r in reached),
        "segment_false_alarm_rate": round(sum(r["malicious"] for r in reached) / segments, 5) if segments else None,
        "uncertain_segments": sum(r["uncertain"] for r in reached),
        "median_fetch_ms": statistics.median(r["fetch_ms"] for r in reached) if reached else None,
        "median_detect_ms": statistics.median(r["detect_ms"] for r in reached) if reached else None,
    }
    return summary, rows, flagged_all


def links():
    """Attack links and ordinary search links, analysed from the address alone (never opened)."""
    d = pd.read_csv(DATASET)
    test = d[d.split == "test"]
    rng = random.Random(42)
    pick = lambda frame: rng.sample(frame.text.astype(str).tolist(), min(LINKS_PER_CLASS, len(frame)))   # noqa: E731
    attacks = pick(test[test.label == 1])
    normal = pick(test[(test.label == 0) & (test.source == "kaggle_text")])          # ordinary text people search for
    print(f"[2/2] Checking {len(attacks)} attack links and {len(normal)} ordinary search links WITHOUT opening them...")
    result = {}
    for name, texts in (("attack_links", attacks), ("normal_links", normal)):
        hits = 0
        for text in texts:
            _, scores = detector.analyse(LINK_BASE + quote(text[:1500], safe=""), "")
            hits += any(s["label"] == "malicious" for s in scores)
        result[name] = {"links": len(texts), "flagged": hits, "rate": round(hits / len(texts), 4) if texts else None}
    return result


def main():
    arg = lambda name, default: int(sys.argv[sys.argv.index(name) + 1]) if name in sys.argv else default   # noqa: E731
    n, skip = arg("--sites", 150), arg("--skip", 0)
    t0 = time.time()
    model.load()
    summary, rows, flagged = real_pages(n, skip)
    summary["site_list_positions"] = f"{skip + 1}-{skip + len(rows)}"
    link_result = links()
    report = {"time": datetime.now().isoformat(timespec="seconds"), "model_trained": datetime.fromtimestamp(
        os.path.getmtime(model.MODEL_FILE)).isoformat(timespec="minutes"), "seconds": round(time.time() - t0),
        "real_pages": summary, "links": link_result, "flagged_pieces": flagged,
        "note": "Real pages: one normal visit per site, nothing else sent. Links: analysed from the address only, never opened."}
    os.makedirs(LOGS_DIR, exist_ok=True)
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1)
    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["site", "reached", "verdict", "segments", "malicious", "uncertain", "fetch_ms", "detect_ms", "error"])
        w.writeheader(); w.writerows(rows)
    s, a, o = summary, link_result["attack_links"], link_result["normal_links"]
    print(f"\n  Real websites : {s['reached']} of {s['sites']} opened, {s['clean']} judged clean ({(s['clean_rate'] or 0):.1%}), "
          f"{s['flagged_sites']} with flagged code; {s['segments_checked']:,} pieces checked, {s['segments_flagged']} flagged")
    print(f"  Attack links  : {a['flagged']} of {a['links']} detected ({a['rate']:.1%})")
    print(f"  Normal links  : {o['flagged']} of {o['links']} flagged ({o['rate']:.1%} false alarms)")
    print(f"  Saved: {OUT_JSON} and {OUT_CSV}  ({report['seconds']} s)")


if __name__ == "__main__":
    main()
