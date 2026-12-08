"""
Measures how long scans really take, so the performance numbers in the report are measured, not guessed.

Run:  python tests/benchmark.py            (starts a stub website; writes models/benchmark_results.csv)
"""
import csv
import logging
import os
import statistics
import time

from support import ROOT, StubSite

import app as api              # noqa: E402
import passive_check           # noqa: E402

logging.getLogger("xss-shield").setLevel(logging.ERROR)
PAGES = ["/?q=shoes", "/stored", "/normal", "/safe?q=x", "/weak", "/secure", "/dom#x"]


def timed(fn, n):
    out = []
    for _ in range(n):
        t = time.perf_counter(); fn(); out.append((time.perf_counter() - t) * 1000)
    return out


def main():
    c, rows = api.app.test_client(), []
    with StubSite() as site:
        c.post("/scan", json={"url": site.url + "/normal"})            # warm-up (loads the model)
        for name, fn, n, per in [
            ("Scan of a page (one normal visit)", lambda: [c.post("/scan", json={"url": site.url + p}) for p in PAGES], 10, len(PAGES)),
            ("Scan of an attack link (code not sent)", lambda: c.post("/scan", json={"url": site.url + "/?q=<script>alert(1)</script>"}), 20, 1),
            ("Protection grade only (one site)", lambda: passive_check.check_url(site.url + "/weak"), 50, 1),
        ]:
            ms = [m / per for m in timed(fn, n)]
            rows.append({"operation": name, "runs": n, "mean_ms": round(statistics.mean(ms)), "max_ms": round(max(ms))})
            print(f"  {name:40} mean {rows[-1]['mean_ms']:>6} ms   max {rows[-1]['max_ms']:>6} ms   ({n} runs)")
    with open(os.path.join(ROOT, "models", "benchmark_results.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)
    print("Note: the test site runs locally, so network time is near zero; real sites add their own response time.")
    print("      For real websites see models/real_site_eval.py (median visit and detection time per site).")


if __name__ == "__main__":
    main()
