"""
Passive Monitoring: checks India's top websites every 24 hours WITHOUT sending any attack.

  SiteListBuilder   Tranco top-1M list (Le Pochat et al., NDSS 2019) -> keep the domains of the monitoring
                    SCOPE (MONITOR_REGION: "IN" = .in, .co.in, .gov.in ...; "GLOBAL" = any domain) -> first
                    MONITOR_MAX_SITES, plus data/sites.txt extras. The registry stores the scope a site was
                    selected from and its domain ending (tld). It does NOT claim a country: country_code is
                    UNKNOWN unless the administrator sets it from reliable information.
  Scheduler         ADAPTIVE, per site: every 24 h normally; every 6 h for sites graded D/F or with a
                    possible XSS risk; hourly for 6 h right after a weakening change; 1 h after a failed
                    check. Every 15 minutes the scheduler checks which sites are due (10 at a time).
  PassiveCheck      passive_check.check_url() on each site (one normal visit + security.txt)
  ChangeTracker     compares each site with its previous SUCCESSFUL result and lists what got weaker
  -> disclosure.py  drafts a report for every real risk, for a person to review

Every run, job, result and finding is stored in the database (database.py), so history survives
restarts. Temporary failures (timeouts, connection errors) are retried up to MONITOR_RETRIES times
and recorded as failed jobs - a site that cannot be reached is NOT a security finding.

Run once by hand:   python monitor.py                 (uses data/tranco_top1m.csv if present)
                    python monitor.py --download      (downloads the Tranco list first)
                    python monitor.py https://example.com https://example.org
"""
import csv
import io
import json
import os
import sys
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from urllib.parse import urlparse

import database as db
from passive_check import status_of
from config import (EXTRA_SITES_FILE, HOURLY_FOR_H, INTERVAL_ELEVATED_H, INTERVAL_HOURLY_H, INTERVAL_NORMAL_H, MONITOR_MAX_SITES,
                    MONITOR_REGION, MONITOR_RETRIES, MONITOR_WORKERS, REGION_SUFFIXES, TRANCO_FILE, TRANCO_URL)

status = {"running": False, "last_run": None, "sites": 0, "done": 0, "error": None}
tranco_status = {"state": "idle", "error": None}


# ---------------- SiteListBuilder ----------------
def is_indian(domain):
    return in_region(domain, "IN")


def in_region(domain, region=MONITOR_REGION):
    d = domain.lower().rstrip(".")
    return any(d.endswith(sfx) for sfx in REGION_SUFFIXES.get(region, ("",)))


def tranco_info():
    """Whether the Tranco list is on disk, and how many Indian (.in) domains it contains."""
    if not os.path.exists(TRANCO_FILE):
        return {"present": False, "domains": 0, "indian": 0} | tranco_status
    return {"present": True} | _count_tranco(*_version(TRANCO_FILE)) | tranco_status


@lru_cache(maxsize=2)
def _count_tranco(path, _mtime):
    """Domains in the list (1M lines): counted once per file version, not on every dashboard refresh."""
    n = indian = 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for row in csv.reader(f):
            if len(row) >= 2:
                n += 1; indian += is_indian(row[1])
    return {"domains": n, "indian": indian}


def download_tranco_background():
    def job():
        tranco_status.update(state="downloading", error=None)
        try:
            download_tranco(); tranco_status.update(state="done")
        except Exception as e:
            tranco_status.update(state="error", error=f"{e.__class__.__name__}: {e}"[:200])
    threading.Thread(target=job, daemon=True, name="tranco-download").start()


def download_tranco():
    import requests
    r = requests.get(TRANCO_URL, timeout=120)
    r.raise_for_status()
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        data = z.read(z.namelist()[0])
    with open(TRANCO_FILE, "wb") as f:
        f.write(data)


def build_site_list(max_sites=MONITOR_MAX_SITES, region=MONITOR_REGION):
    return list(site_sources(max_sites, region))


def _version(path):
    return path, (os.path.getmtime(path) if os.path.exists(path) else None)


def site_sources(max_sites=MONITOR_MAX_SITES, region=MONITOR_REGION):
    """{url: scope}: sites from the Tranco list get the monitoring scope (IN or GLOBAL); sites added by
    hand (data/sites.txt, or added in the dashboard) are always MANUAL. The file part is cached until a file changes."""
    sites = dict(_site_sources(max_sites, region, _version(TRANCO_FILE), _version(EXTRA_SITES_FILE)))
    for r in db.rows("SELECT url FROM sites WHERE monitored=1 AND enabled=1 ORDER BY id"):
        if len(sites) < max_sites:
            sites.setdefault(r["url"], "MANUAL")
    return sites


@lru_cache(maxsize=4)
def _site_sources(max_sites, region, tranco, extra):
    (tranco_file, _), (extra_file, _) = tranco, extra
    sites, seen = {}, set()
    if os.path.exists(tranco_file):
        with open(tranco_file, encoding="utf-8") as f:
            for row in csv.reader(f):
                if len(row) >= 2 and in_region(row[1], region) and row[1] not in seen:
                    seen.add(row[1]); sites[f"https://{row[1]}/"] = region
                    if len(sites) >= max_sites:
                        break
    if os.path.exists(extra_file):
        with open(extra_file, encoding="utf-8") as f:
            for line in f:
                u = line.strip()
                if u and not u.startswith("#"):
                    d = u.split("/")[2] if "://" in u else u
                    if d not in seen and len(sites) < max_sites:
                        seen.add(d); sites[u if "://" in u else f"https://{u}/"] = "MANUAL"
    return sites


# ---------------- ChangeTracker ----------------
def compare(prev, cur):
    """What got weaker since the previous run. Both are passive_check results (or error records)."""
    if not prev or prev.get("error") or cur.get("error"):
        return []
    changes, order = [], "ABCDF"
    if order.index(cur["grade"]) > order.index(prev["grade"]):
        changes.append(f"Grade dropped from {prev['grade']} to {cur['grade']}")
    p = {c["name"]: c for c in prev["checks"]}
    for c in cur["checks"]:
        if p.get(c["name"], {}).get("passed") and status_of(c) == "FAIL":
            changes.append(f"{c['name']} check now fails: {c['detail']}")
    old_risky = {(r["source"], r["sink"]) for r in prev.get("risky_scripts", [])}
    for r in cur.get("risky_scripts", []):
        if (r["source"], r["sink"]) not in old_risky:
            changes.append(f"New risky script: {r['source']} -> {r['sink']}")
    old_ext = set(next((c.get("items", []) for c in prev["checks"] if c["name"] == "Subresource Integrity"), []))
    for u in next((c.get("items", []) for c in cur["checks"] if c["name"] == "Subresource Integrity"), []):
        if u not in old_ext:
            changes.append(f"New external script without SRI: {u}")
    if prev.get("security_txt", {}).get("found") and not cur.get("security_txt", {}).get("found"):
        changes.append("security.txt was removed")
    return changes


# ---------------- one run ----------------
TEMPORARY = ("took too long", "Could not connect", "error 5", "error 429")


def _check_one(url):
    """Passive check of one site, with retries for temporary failures."""
    from fetcher import FetchError
    from passive_check import check_url
    t, attempts, err = time.perf_counter(), 0, None
    while attempts <= MONITOR_RETRIES:
        attempts += 1
        try:
            r = check_url(url)
            break
        except FetchError as e:
            err = str(e)
            if not any(k in err for k in TEMPORARY) or attempts > MONITOR_RETRIES:
                r = {"url": url, "error": err}; break
            time.sleep(2 * attempts)            # back off before retrying
        except Exception as e:                  # one bad site must never stop the run
            r = {"url": url, "error": e.__class__.__name__}; break
    r["site"], r["attempts"], r["seconds"] = url, attempts, round(time.perf_counter() - t, 2)
    return r


def _previous_success(site_id):
    row = db.one("SELECT result_json FROM scan_results WHERE site_id=? ORDER BY id DESC LIMIT 1", (site_id,))
    return json.loads(row["result_json"]) if row else None


def _reschedule(site_id, r):
    """Adaptive schedule: decide when this site is checked next."""
    now = datetime.now(timezone.utc)
    site = db.one("SELECT hourly_until FROM sites WHERE id=?", (site_id,))
    hourly_until = site and site["hourly_until"]
    if r.get("error"):
        interval, reason, until = INTERVAL_HOURLY_H, "could not scan - retry", hourly_until
    elif r.get("changes"):
        interval, reason = INTERVAL_HOURLY_H, "weakening change - temporary hourly rechecks"
        until = (now + timedelta(hours=HOURLY_FOR_H)).isoformat(timespec="seconds")
    elif hourly_until and datetime.fromisoformat(hourly_until) > now:
        interval, reason, until = INTERVAL_HOURLY_H, "temporary hourly rechecks", hourly_until
    elif r.get("grade") in ("D", "F") or r.get("risky_scripts"):
        interval, reason, until = INTERVAL_ELEVATED_H, "weak protection - elevated monitoring", None
    else:
        interval, reason, until = INTERVAL_NORMAL_H, "normal", None
    with db.tx() as c:
        c.execute("UPDATE sites SET interval_h=?, schedule_reason=?, hourly_until=?, next_check_at=? WHERE id=?",
                  (interval, reason, until, (now + timedelta(hours=interval)).isoformat(timespec="seconds"), site_id))


def due_sites():
    """Sites from the current site list that are due now (never checked, or next_check_at has passed)."""
    wanted = build_site_list()
    for u in wanted:
        db.site_id(u)
    now = db.now()
    due = {r["url"] for r in db.rows("SELECT url FROM sites WHERE enabled=1 AND (next_check_at IS NULL OR next_check_at <= ?)", (now,))}
    return [u for u in wanted if u in due]


def _job_results(where, args=()):
    """Jobs matching `where`, each with its stored result (one query, no per-job lookups)."""
    out = []
    for j in db.rows("SELECT j.status, j.error, j.attempts, j.seconds, s.url, r.result_json, r.changes_json, r.created_at "
                     "FROM scan_jobs j JOIN sites s ON s.id=j.site_id LEFT JOIN scan_results r ON r.job_id=j.id "
                     f"WHERE {where} ORDER BY j.id", args):
        if j["result_json"]:
            r = json.loads(j["result_json"]) | {"changes": json.loads(j["changes_json"]), "checked_at": j["created_at"]}
        else:
            r = {"error": j["error"] or "failed", "pending": j["status"] == "queued", "changes": []}
        out.append(r | {"site": j["url"], "attempts": j["attempts"], "seconds": j["seconds"]})
    return out


def load_latest(with_results=True):
    run = db.one("SELECT * FROM monitor_runs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1")
    if not run:
        return {"run_at": None, "results": []}
    return {"run_id": run["id"], "run_at": run["finished_at"], "seconds": run["seconds"], "sites": run["sites"],
            "scanned": run["scanned"], "failed": run["failed"],
            "results": _job_results("j.run_id=?", (run["id"],)) if with_results else []}


def _compact(r):
    """What the dashboard table shows: a few hundred bytes per site instead of every check's details."""
    return {k: r.get(k) for k in ("site", "grade", "score", "error", "pending", "changes", "checked_at")} |            {"failed": [c["name"] for c in r.get("checks", []) if status_of(c) == "FAIL"], "risky": len(r.get("risky_scripts", []))}


def latest_per_site(compact=False):
    """For the dashboard: the summary of the latest run, but the LATEST RESULT OF EVERY SITE, so sites
    checked in an earlier run stay visible. Disabled sites are left out; sites on this laptop come first."""
    results = _job_results("s.enabled=1 AND j.id IN (SELECT MAX(id) FROM scan_jobs GROUP BY site_id)")
    results.sort(key=lambda r: (not r["site"].startswith(("http://localhost", "http://127.0.0.1")), r["site"]))
    return load_latest(with_results=False) | {"results": [_compact(r) for r in results] if compact else results}


def history(url, limit=30):
    """Grade history of one site (oldest first) - for trends on the dashboard."""
    return db.rows("SELECT r.created_at, r.grade, r.score FROM scan_results r JOIN sites s ON s.id=r.site_id "
                   "WHERE s.url=? ORDER BY r.id DESC LIMIT ?", (url, limit))[::-1]


_run_lock = threading.Lock()


QUICK_CHECK_MAX = 5          # up to this many websites are checked at once, even during a big scheduled run


def run_once(sites=None, workers=MONITOR_WORKERS, scope=None):
    """One monitoring run. Runs never overlap: a second run waits until the first has finished."""
    with _run_lock:
        return _run_once(sites, workers, scope)


def check_now(sites):
    """A quick check of a few websites (for example one just added in the dashboard). It starts at once, even
    while a big scheduled run of the site list is going, and leaves that run's progress counter alone."""
    return _run_once(list(sites)[:QUICK_CHECK_MAX], workers=QUICK_CHECK_MAX, track=False)


def _run_once(sites=None, workers=MONITOR_WORKERS, scope=None, track=True):
    """scope: {url: scope} from site_sources(), or one scope for all; sites given by hand are MANUAL.
    track: show this run's progress in `status` (the dashboard's "x of y sites checked")."""
    import disclosure
    if not sites:
        scope = site_sources(); sites = list(scope)
    if not sites:
        raise ValueError("No sites to monitor: add data/tranco_top1m.csv (python monitor.py --download) or data/sites.txt")
    if track:
        status.update(running=True, error=None, sites=len(sites), done=0)
    started, t0 = db.now(), time.perf_counter()
    with db.tx() as c:
        run_id = c.execute("INSERT INTO monitor_runs (started_at, sites) VALUES (?, ?)", (started, len(sites))).lastrowid
        jobs = {}
        for u in sites:
            sid = db.site_id(u, con=c)
            host = (urlparse(u).hostname or "").lower()
            site_scope = scope.get(u, "MANUAL") if isinstance(scope, dict) else (scope or "MANUAL")
            c.execute("UPDATE sites SET scope=?, tld=? WHERE id=?",
                      (site_scope, "." + host.rsplit(".", 1)[-1] if "." in host else None, sid))
            jobs[u] = (sid, c.execute("INSERT INTO scan_jobs (run_id, site_id, scan_type, status, started_at) VALUES (?,?,?,?,?)",
                                      (run_id, sid, "passive", "queued", started)).lastrowid)
    with ThreadPoolExecutor(max_workers=workers) as pool:        # bounded worker pool
        def counted(u):
            r = _check_one(u)
            if track:
                status["done"] += 1                         # live progress for the dashboard
            return r
        results = list(pool.map(counted, sites))
    for r in results:
        sid, jid = jobs[r["site"]]
        r["changes"] = compare(_previous_success(sid), r)
        _reschedule(sid, r)                                         # every site, including failed ones
        with db.tx() as c:                                         # one transaction per site: job + result + findings
            if r.get("error"):
                c.execute("UPDATE scan_jobs SET status='failed', attempts=?, completed_at=?, seconds=?, error=? WHERE id=?",
                          (r["attempts"], db.now(), r["seconds"], r["error"], jid))
                continue
            c.execute("UPDATE scan_jobs SET status='done', attempts=?, completed_at=?, seconds=? WHERE id=?",
                      (r["attempts"], db.now(), r["seconds"], jid))
            rid = c.execute("INSERT INTO scan_results (job_id, site_id, score, grade, result_json, changes_json, created_at) "
                            "VALUES (?,?,?,?,?,?,?)", (jid, sid, r["score"], r["grade"], json.dumps(r), json.dumps(r["changes"]),
                                                      db.now())).lastrowid
            for f in disclosure.issues_of(r):
                c.execute("INSERT INTO security_findings (scan_id, category, severity, title, evidence, recommendation, created_at) "
                          "VALUES (?,?,?,?,?,?,?)", (rid, f["category"], f["severity"], f["title"], f["evidence"], f["fix"], db.now()))
    scanned = sum(1 for r in results if not r.get("error"))
    with db.tx() as c:
        c.execute("UPDATE monitor_runs SET finished_at=?, scanned=?, failed=?, seconds=? WHERE id=?",
                  (db.now(), scanned, len(results) - scanned, round(time.perf_counter() - t0, 1), run_id))
    disclosure.update_from_run(results)
    if track:
        status.update(running=False, last_run=db.now())
    return load_latest()


# ---------------- Daily Scheduler ----------------
def _loop():
    while True:
        if not status["running"]:
            try:
                due = due_sites()
                if due:
                    run_once(due, scope=site_sources())       # each site keeps its own source (IN/GLOBAL or MANUAL)
            except Exception as e:
                status.update(running=False, error=str(e))
        time.sleep(900)          # check every 15 minutes which sites are due


def start_daily_monitor():
    threading.Thread(target=_loop, daemon=True, name="passive-monitor").start()


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["--download"]:
        print("downloading Tranco list ..."); download_tranco(); args = args[1:]
    run = run_once(args or None)
    print(f"{run['scanned']}/{run['sites']} sites scanned in {run['seconds']} s")
    for r in run["results"]:
        if r.get("error"):
            print(f"  ----  {r['site']}: could not scan ({r['error']})")
        else:
            print(f"  {r['grade']} {r['score']:>3}  {r['site']}" + (f"   changes: {r['changes']}" if r["changes"] else ""))
