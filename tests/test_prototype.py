"""
Product prototype checks: the flows a user runs with XSS Shield on this laptop, with no demo apps.

  - Attacker Watch on REAL access logs: register a log file (followed live), stop following it,
    upload log lines, separate visitors per site, reading continues after a restart
  - Passive monitor: add your own websites to the monitoring list, remove them, Tranco list status
  - Which addresses can be scanned (local test apps yes, other private addresses no)

Run:  python tests/test_prototype.py      (temporary database and log files; a stub website for one run)
"""
import os
import shutil
import tempfile
import time

from support import ROOT, StubSite, case, finish, log_line

import config                         # noqa: E402
TMP = tempfile.mkdtemp()
config.DB_FILE = os.path.join(TMP, "p.db"); config.SALT_FILE = os.path.join(TMP, "salt.key")
config.TRANCO_FILE = os.path.join(TMP, "tranco.csv")
import database as db                 # noqa: E402
db.DB_FILE = config.DB_FILE
import attacker_watch                 # noqa: E402
attacker_watch.SALT_FILE = config.SALT_FILE
import app as api                     # noqa: E402
import monitor                        # noqa: E402
import url_guard                      # noqa: E402
monitor.TRANCO_FILE = config.TRANCO_FILE

SITE, OTHER = "https://shop.example.in/", "https://blog.example.in/"
SCOUT = [log_line(f"/page{i}", ua="XSStrike/3.1", ip="198.51.100.9", status=404) for i in range(25)]
ATTACK = log_line("/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E", ua="XSStrike/3.1", ip="198.51.100.9")
NORMAL = [log_line(p, ip="203.0.113.5") for p in ("/", "/products", "/search?q=phone")]


def append(path, lines):
    with open(path, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def wait_for(fn, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.25)
    return False


def main():
    c = api.app.test_client()
    attacker_watch.WATCH_POLL_S = 0.5
    case("No demo site: the watch answers with no site until you register one",
         c.get("/api/watch").get_json()["site"] is None and c.get("/api/watch/sources").get_json() == [])
    page = c.get("/").data.decode()
    case("The dashboard has no demo shop left", "8080" not in page and "fake_attacker" not in page)

    # ---------- Attacker Watch on a real access log ----------
    log = os.path.join(TMP, "access.log")
    append(log, NORMAL)
    r = c.post("/api/watch/sources", json={"site": SITE, "log_path": os.path.join(TMP, "missing.log")})
    case("A log path that does not exist is refused with the reason", r.status_code == 400 and "no log file" in r.get_json()["error"], r.get_json())
    r = c.post("/api/watch/sources", json={"site": SITE + "any/page", "log_path": log})
    src = r.get_json()
    case("Registering a log file stores it for the site's origin", r.status_code == 201 and src["site"] == SITE and src["log_path"] == log, src)
    case("Registering the same log for another site is refused",
         c.post("/api/watch/sources", json={"site": OTHER, "log_path": log}).status_code == 400)
    get = lambda: c.get(f"/api/watch?site={SITE}").get_json()   # noqa: E731
    case("Lines already in the log are read", wait_for(lambda: len(get()["visitors"]) == 1), get()["visitors"])
    append(log, SCOUT + [ATTACK])
    case("New lines are followed live: the attacker reaches Attacking",
         wait_for(lambda: any(v["stage"] == "Attacking" for v in get()["visitors"])), get()["visitors"])
    w = get()
    case("The watch view names the site and the log it reads", w["site"] == SITE and w["logs"] == [log] and SITE in w["sites"], w)
    case("Incidents are recorded for the site", {"reconnaissance", "xss_attempt"} <= {i["incident_type"] for i in w["incidents"]}, w["incidents"])
    case("The read position is saved, so a restart does not read the lines again",
         wait_for(lambda: int(db.kv_get("watch_offset:" + log, "0")) == os.path.getsize(log)))
    case("Stopping a log source works", c.delete(f"/api/watch/sources/{src['id']}").status_code == 204
         and c.get("/api/watch/sources").get_json() == [])
    time.sleep(1)
    before = len(get()["visitors"])
    append(log, [log_line("/", ip="192.0.2.44")])
    time.sleep(1.5)
    case("...after which new lines are no longer read", len(get()["visitors"]) == before)
    case("...and the findings so far are kept", any(v["stage"] == "Attacking" for v in get()["visitors"]))
    case("Removing an unknown source answers 404", c.delete("/api/watch/sources/999").status_code == 404)

    # ---------- uploading log lines ----------
    r = c.post("/api/watch/ingest", json={"site": OTHER, "lines": NORMAL + SCOUT}).get_json()
    case("Uploaded lines are read for that site", r["parsed"] == len(NORMAL + SCOUT) and r["site"] == OTHER, r)
    other = c.get(f"/api/watch?site={OTHER}").get_json()
    case("Each site keeps its own visitors", len(other["visitors"]) == 2 and OTHER in other["sites"], other["visitors"])
    case("Uploads above the limit are refused", c.post("/api/watch/ingest", json={
        "site": OTHER, "lines": ["x"] * (config.MAX_UPLOAD_LINES + 1)}).status_code == 400)

    # ---------- your websites on the passive monitoring list ----------
    r = c.post("/api/sites", json={"url": "https://my-company.example/about"})
    sid = r.get_json()["id"]
    mine = c.get("/api/sites?monitored=1").get_json()
    case("Adding a website puts its origin on your monitoring list", r.status_code == 201 and [s["url"] for s in mine] == ["https://my-company.example/"], mine)
    case("...and the scheduler checks it", monitor.site_sources().get("https://my-company.example/") == "MANUAL")
    case("Removing it takes it off the list", c.delete(f"/api/sites/{sid}").status_code == 204
         and c.get("/api/sites?monitored=1").get_json() == [] and "https://my-company.example/" not in monitor.site_sources())
    case("Removing a site that is not on the list answers 404", c.delete(f"/api/sites/{sid}").status_code == 404)
    with StubSite() as stub:
        monitor.run_once([f"{stub.url}/weak", f"{stub.url}/secure"])
        case("Monitoring progress counts the sites checked", monitor.status["done"] == 2 and monitor.status["sites"] == 2, monitor.status)
        busy = dict(monitor.status)
        monitor.status.update(running=True, sites=1000, done=262)          # as during a big scheduled run
        r = c.post("/api/monitor/run", json={"urls": [f"{stub.url}/normal"]})
        graded = wait_for(lambda: db.one("SELECT 1 FROM scan_results r JOIN sites s ON s.id=r.site_id WHERE s.url=?", (f"{stub.url}/normal",)))
        case("A website just added is checked at once, even during a big scheduled run", r.status_code == 202 and graded, r.get_json())
        case("...without touching the big run's progress counter", monitor.status["done"] == 262 and monitor.status["sites"] == 1000)
        case("A full-list run still waits for its turn", c.post("/api/monitor/run", json={}).status_code == 409)
        monitor.status.clear(); monitor.status.update(busy)

    # ---------- data behind the dashboard ----------
    m = c.get("/api/models/metrics").get_json()
    case("Models tab gets the live results of the deployed model", m["deployed"] and m["comparison"] and m["dataset"]["samples"] > 0
         and m["validation"]["accuracy"] >= 0.9, {k: m.get(k) for k in ("deployed", "validation")})
    full, compact = c.get("/api/monitor").get_json()["results"], c.get("/api/monitor?compact=1").get_json()["results"]
    case("Monitor table data is compact: same sites, failed checks by name, no per-check details",
         [r["site"] for r in compact] == [r["site"] for r in full] and all("checks" not in r and "failed" in r for r in compact), compact[:1])
    attacker_watch.watches.clear()                      # as after a restart: nothing in memory
    case("Visitors survive a restart (read back from the database)",
         len(c.get(f"/api/watch?site={OTHER}").get_json()["visitors"]) == 2)

    # ---------- which addresses can be scanned ----------
    case("OWASP Juice Shop (3000) and DVWA (4280) on this laptop can be scanned",
         url_guard.is_safe("http://localhost:3000/") and url_guard.is_safe("http://localhost:4280/"))
    case("The removed demo ports are blocked like any private address",
         not url_guard.is_safe("http://localhost:8080/") and not url_guard.is_safe("http://localhost:8000/"))
    case("Other private addresses stay blocked (router, XSS Shield's own API)",
         not url_guard.is_safe("http://192.168.1.1/") and not url_guard.is_safe("http://localhost:5000/"))

    # ---------- Tranco list ----------
    case("Tranco status works before downloading", c.get("/api/monitor/tranco").get_json()["present"] is False)
    with open(config.TRANCO_FILE, "w") as f:
        f.write("1,google.com\n2,sbi.co.in\n3,amazon.in\n4,bbc.co.uk\n")
    info = c.get("/api/monitor/tranco").get_json()
    case("Tranco status counts domains and Indian domains", info["present"] and info["domains"] == 4 and info["indian"] == 2, info)
    case("No demo files are left in the project", not any(os.path.exists(os.path.join(ROOT, d)) for d in ("demo", "my_site")))

    for s in attacker_watch.sources():
        attacker_watch.unfollow(s["log_path"])
    shutil.rmtree(TMP, ignore_errors=True)
    finish()


if __name__ == "__main__":
    main()
