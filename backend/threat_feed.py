"""
Live XSS threat feed: only IMPORTANT, VERIFIED XSS vulnerabilities, refreshed daily.

Sources (all official and free):
  CISA KEV  - XSS flaws the US government has CONFIRMED attackers are exploiting
  NIST NVD  - official CVE records; we look at XSS (CWE-79) published in the last 30 days
  FIRST EPSS - daily probability (0-100%) that a CVE will be exploited in the next 30 days

What is shown:
  "Under attack"  : every XSS entry in CISA KEV (newest first)
  "Watch list"    : new XSS CVEs that matter - CVSS >= 7.0, or EPSS in the top 10%,
                    and not rejected by NVD. Everything else (minor bugs) is left out.
Nothing is invented: if a source fails, the last real copy is kept and marked with its date.

Endpoint:  GET /api/xss-feed            cached, refreshed every 24 h
           GET /api/xss-feed?refresh=1  force a fresh download
Self-test: python threat_feed.py        downloads and prints a summary
"""
import json
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone

import requests
from flask import Blueprint, jsonify, request

BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
CACHE_FILE = os.path.join(BASE_DIR, "..", "logs", "xss_feed.json")
MAX_AGE    = 24 * 60 * 60
KEV_URL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL   = "https://api.first.org/data/v1/epss"
HEADERS    = {"User-Agent": "XSS-Shield/1.0 (academic project)"}

WATCH_DAYS       = 30      # look at XSS CVEs published in this many days
MIN_CVSS         = 7.0     # "high" severity or above
MIN_EPSS_PCT     = 0.90    # or in the top 10% most likely to be exploited
WATCH_LIMIT      = 15
NVD_PAGE         = 2000    # NVD maximum per request
NVD_PAUSE        = 6       # seconds between NVD pages (public rate limit: 5 requests / 30 s)
_lock = threading.Lock()
XSS_NAME = re.compile(r"cross[- ]site scripting", re.I)


# ── sources ───────────────────────────────────────────────────────────
def _get(url, **kw):
    r = requests.get(url, headers={**HEADERS, **kw.pop("headers", {})}, timeout=kw.pop("timeout", 60), **kw)
    r.raise_for_status()
    return r.json()


def fetch_kev():
    """All XSS vulnerabilities confirmed exploited by CISA, newest first."""
    vulns = _get(KEV_URL).get("vulnerabilities", [])
    xss = [v for v in vulns if "CWE-79" in (v.get("cwes") or []) or XSS_NAME.search(v.get("vulnerabilityName", ""))]
    xss.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
    return [{"cve": v.get("cveID"), "vendor": v.get("vendorProject"), "product": v.get("product"),
             "added": v.get("dateAdded"), "summary": v.get("shortDescription"),
             "ransomware": v.get("knownRansomwareCampaignUse") == "Known"} for v in xss]


def _cvss(metrics):
    """Highest base score from any CVSS version and any scorer (NIST or the vendor)."""
    best = (None, None)
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []):
            score = m["cvssData"].get("baseScore")
            sev = m["cvssData"].get("baseSeverity") or m.get("baseSeverity")
            if score is not None and (best[0] is None or score > best[0]):
                best = (score, sev)
    return best


def _product(cve):
    """Vendor and product from the official CPE data, when NIST has added it."""
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                parts = m.get("criteria", "").split(":")
                if len(parts) > 5:
                    return parts[3].replace("_", " ").title(), parts[4].replace("_", " ").title()
    return None, None


def fetch_nvd(days=WATCH_DAYS):
    """XSS CVEs published in the last `days` days (all pages), rejected ones excluded."""
    end, items, start_index = datetime.now(timezone.utc), [], 0
    start = end - timedelta(days=days)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.getenv("NVD_API_KEY") else {}
    while True:
        page = _get(NVD_URL + "?noRejected", headers=headers, timeout=90, params={
            "cweId": "CWE-79", "pubStartDate": start.strftime(fmt), "pubEndDate": end.strftime(fmt),
            "resultsPerPage": NVD_PAGE, "startIndex": start_index})
        for v in page.get("vulnerabilities", []):
            c = v["cve"]
            if c.get("vulnStatus") == "Rejected":
                continue
            score, sev = _cvss(c.get("metrics", {}))
            vendor, product = _product(c)
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            items.append({"cve": c["id"], "published": c.get("published"), "status": c.get("vulnStatus"),
                          "score": score, "severity": sev, "vendor": vendor, "product": product,
                          "summary": desc})
        start_index += page.get("resultsPerPage", 0)
        if start_index >= page.get("totalResults", 0) or not page.get("vulnerabilities"):
            return items
        time.sleep(NVD_PAUSE)


def fetch_epss(cves):
    """{cve: (probability, percentile)} from FIRST EPSS, in batches the API accepts."""
    out, batch = {}, []
    for cve in cves + [None]:
        if cve and len(",".join(batch + [cve])) < 1900:
            batch.append(cve)
            continue
        if batch:
            for row in _get(EPSS_URL, params={"cve": ",".join(batch)}).get("data", []):
                out[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
        batch = [cve] if cve else []
    return out


# ── importance rules ──────────────────────────────────────────────────
def watch_list(nvd_items, epss, kev_cves):
    """Keep only new XSS CVEs that matter, each with the reason it was kept."""
    keep = []
    for v in nvd_items:
        prob, pct = epss.get(v["cve"], (None, None))
        reasons = []
        if v["cve"] in kev_cves:
            reasons.append("Confirmed exploited")
        if v["score"] is not None and v["score"] >= MIN_CVSS:
            reasons.append(f"High severity ({v['score']})")
        if pct is not None and pct >= MIN_EPSS_PCT:
            reasons.append(f"Top {max(1, round((1 - pct) * 100))}% most likely to be attacked")
        if reasons:
            keep.append({**v, "epss": prob, "epss_percentile": pct, "reasons": reasons})
    keep.sort(key=lambda v: (v["cve"] in kev_cves, v["epss"] or 0, v["score"] or 0), reverse=True)
    return keep[:WATCH_LIMIT]


# ── cache ─────────────────────────────────────────────────────────────
def _read_cache():
    try:
        with open(CACHE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _write_cache(feed):
    os.makedirs(os.path.dirname(CACHE_FILE), exist_ok=True)
    tmp = CACHE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(feed, f, indent=1)
    os.replace(tmp, CACHE_FILE)


def _age_seconds(feed):
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(feed["updated_at"])).total_seconds()
    except Exception:
        return float("inf")


def build_feed(cached=None):
    feed = {"updated_at": datetime.now(timezone.utc).isoformat(), "errors": [], "rules": {
        "watch_days": WATCH_DAYS, "min_cvss": MIN_CVSS, "min_epss_percentile": MIN_EPSS_PCT}}
    cached = cached or {}
    try:
        feed["kev"] = fetch_kev()
    except Exception as e:
        feed["errors"].append(f"CISA KEV: {e.__class__.__name__}")
        feed["kev"], feed["kev_from"] = cached.get("kev"), cached.get("kev_from") or cached.get("updated_at")
    try:
        nvd = fetch_nvd()
        kev_cves = {v["cve"] for v in feed.get("kev") or []}
        epss = fetch_epss(sorted({v["cve"] for v in nvd} | {v["cve"] for v in feed.get("kev") or []}))
        feed["watch"] = watch_list(nvd, epss, kev_cves)
        feed["watch_scanned"] = len(nvd)
        for v in feed.get("kev") or []:
            v["epss"] = epss.get(v["cve"], (None, None))[0]
    except Exception as e:
        feed["errors"].append(f"NVD/EPSS: {e.__class__.__name__}")
        for k in ("watch", "watch_scanned"):
            feed[k] = cached.get(k)
        feed["watch_from"] = cached.get("watch_from") or cached.get("updated_at")
    return feed


def get_feed(force=False):
    with _lock:
        cached = _read_cache()
        if cached and not force and _age_seconds(cached) < MAX_AGE:
            return cached
        feed = build_feed(cached)
        if feed.get("kev") is not None or feed.get("watch") is not None:
            _write_cache(feed)
            return feed
        if cached:
            return cached
        raise RuntimeError("; ".join(feed["errors"]) or "No source reachable")


def start_daily_refresh():
    """Check every hour; download again once the copy is 24 hours old."""
    def loop():
        while True:
            try:
                get_feed()
            except Exception as e:
                print("[threat_feed] refresh failed:", e)
            time.sleep(60 * 60)
    threading.Thread(target=loop, daemon=True).start()


# ── Flask blueprint ───────────────────────────────────────────────────
feed_bp = Blueprint("xss_feed", __name__)


@feed_bp.route("/api/xss-feed", methods=["GET"])
def xss_feed():
    try:
        return jsonify(get_feed(force=request.args.get("refresh") == "1"))
    except Exception as e:
        return jsonify({"error": str(e)}), 503


if __name__ == "__main__":
    f = get_feed(force=True)
    print("Updated:", f["updated_at"], "| errors:", f["errors"] or "none")
    kev = f.get("kev") or []
    print(f"\nUnder attack: {len(kev)} XSS flaws confirmed exploited. Newest:")
    for v in kev[:5]:
        print(f"  {v['added']}  {v['cve']:<16} {v['vendor']} {v['product']}")
    print(f"\nWatch list: {len(f.get('watch') or [])} important of {f.get('watch_scanned')} new XSS CVEs:")
    for v in (f.get("watch") or [])[:10]:
        print(f"  {v['published'][:10]}  {v['cve']:<16} {', '.join(v['reasons'])}")
