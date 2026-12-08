"""
XSS Shield API.

  GET  /health          is the server up, is the model loaded
  POST /scan            {"url": ...}               one normal visit -> model -> XSS or not (+ protection grade)
  POST /predict         {"text": ...}              score one piece of text (for testing)
  GET  /api/scans       scan history for the dashboard
  POST /api/learn       {"text": ..., "label": 1 or 0}  teach the model a new example
  GET  /api/learning    self-learning status and history
  GET  /api/xss-feed    live XSS threat feed (CISA + NVD), refreshed daily

  POST /api/passive              {"url": ...}   passive protection check only (no attack sent)
  GET  /api/monitor              latest passive monitoring run + status
  POST /api/monitor/run          {"urls": [...]} start a run now (default: the full site list)
  GET  /api/sites?monitored=1    websites you added to the monitoring list
  POST /api/sites                {"url": ...}   add a website to the monitoring list (normal visits only)
  DELETE /api/sites/<id>         take it off the list (history is kept)
  GET  /api/disclosures          all disclosure reports
  POST /api/disclosures/<id>/approve            mark Reported, write the e-mail to logs/outbox/
  POST /api/disclosures/<id>/status   {"status": "Acknowledged" | "Fixed"}
  GET  /api/watch                Attacker Watch: visitors, stages and alerts from the access log

  GET  /api/watch/incidents            incidents with risk score
  GET  /api/watch/incidents/<id>       one incident with its evidence
  POST /api/watch/incidents/<id>/status {"status": "Open" | "Investigating" | "Closed"}
  GET  /api/watch/sources              registered access-log files of your sites (followed live)
  POST /api/watch/sources              {"site": URL, "log_path": full path}  register one and start following it
  DELETE /api/watch/sources/<id>       stop following a log file (findings are kept)
  POST /api/watch/ingest               {"site": URL, "lines": [...]} upload access-log lines of one of your sites
  GET  /api/models                     model versions and the behaviour model's evaluation
  GET  /api/models/metrics             live results of the deployed models (comparison, validation, dataset)
  GET  /api/learning/conflicts         samples with conflicting labels, for administrator review
  POST /api/learning/conflicts/<fingerprint>/resolve   {"label": 0 | 1}  (wrong-label records are kept as 'discarded')

Security: the server listens on 127.0.0.1 only (this computer) and serves the dashboard itself (same
origin, no wildcard CORS). There is no login. No test input or attack is ever sent to a website: the
scanner and the passive monitor only make normal visits.

Run:  python app.py      then open http://127.0.0.1:5000/
Every scan prints one log line per step with its time, so you can see where it fails.
"""
import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from bs4 import BeautifulSoup
from flask import Flask, jsonify, request, send_from_directory

import anomaly_detector
import attacker_watch
import database as db
import detector
import disclosure
import incident_manager
import learner
import model
import monitor
import passive_check
import risk
import scan_log
from config import ALLOWED_ORIGINS, API_HOST, API_PORT, MAX_UPLOAD_LINES, MONITOR_ENABLED
from url_guard import origin
from validation import InvalidInput, clean_text, validate_url
from fetcher import FetchError, fetch_page
from threat_feed import feed_bp, start_daily_refresh

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("xss-shield")

FRONTEND = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "frontend")
app = Flask(__name__)
app.register_blueprint(feed_bp)


@app.after_request
def security_headers(resp):
    origin = request.headers.get("Origin")
    if origin in ALLOWED_ORIGINS:              # explicit origins only - no wildcard
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Admin-Token"
        resp.headers["Vary"] = "Origin"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@app.get("/")
def dashboard():                               # the dashboard is served by Flask itself (same origin)
    return send_from_directory(FRONTEND, "index.html")


@app.get("/<path:name>")
def frontend_file(name):
    if name in ("app.js", "styles.css", "incidents.js"):
        return send_from_directory(FRONTEND, name)
    return jsonify({"error": "Not found"}), 404


def fail(step, message, status):
    log.warning("scan failed at %s: %s", step, message)
    return jsonify({"error": message, "step": step}), status


@app.errorhandler(InvalidInput)
def invalid_input(e):
    return fail("input", str(e), 400)


@app.errorhandler(FetchError)
def fetch_failed(e):
    return fail("fetch", str(e), 422)


def get_field(name):
    value = (request.get_json(silent=True) or {}).get(name, "")
    return clean_text(value).strip() if isinstance(value, str) else ""


def get_label():
    label = (request.get_json(silent=True) or {}).get("label")
    if label not in (0, 1):
        raise InvalidInput("Label must be 1 (attack) or 0 (safe).")
    return label


@app.get("/health")
def health():
    return jsonify({"status": "ok", "model_loaded": model.is_loaded()})


_io = ThreadPoolExecutor(max_workers=4, thread_name_prefix="scan-io")   # security.txt while the model runs


@app.post("/scan")
def scan():
    """One normal visit to the page, then the model decides for every piece of code: XSS or not.
    No attack is ever sent: URL parameters that contain code are judged from the address and left out
    of the visit. The protection grade comes from the same response; security.txt is fetched in
    parallel with the model, and the HTML is parsed once for both."""
    timings, t = {}, time.perf_counter()

    def step(name):
        nonlocal t
        now = time.perf_counter()
        timings[name] = round((now - t) * 1000)
        log.info("  %-9s %5d ms", name, timings[name])
        t = now

    url = validate_url(get_field("url"))
    log.info("SCAN %s", url)
    visit, withheld = detector.visit_url(url)
    if withheld:
        log.info("  not sent  parameter(s) with code: %s", ", ".join(withheld))
    security_txt = _io.submit(passive_check.fetch_security_txt, visit)       # at the same time as the visit
    try:
        fetched, page_error = fetch_page(visit), None
    except FetchError as e:              # the link itself can still be judged (e.g. no internet, site down)
        fetched, page_error = None, str(e)
        log.info("  page      could not be opened: %s", page_error)
    final_url, page = (fetched["final_url"], fetched["html"]) if fetched else (url, "")
    if fetched and origin(final_url) != origin(visit):                       # redirected to another site
        security_txt = _io.submit(passive_check.fetch_security_txt, final_url)
    step("fetch")

    soup = BeautifulSoup(page, "html.parser")                  # parsed once: detection and the grade share it
    try:
        pieces, scores = detector.analyse(url, page, soup)
    except FileNotFoundError as e:
        return fail("model", str(e), 503)
    step("detect")

    if page_error and not any(s["label"] == "malicious" for s in scores):
        raise FetchError(page_error)                 # nothing to report about a page that could not be read
    passive = passive_check.check(fetched, security_txt.result(), soup) if fetched else None
    step("passive")

    # Would attack code from the URL run? A withheld parameter was not sent, and an unopened page was not
    # seen, so that is not known (None). A sent one must appear unescaped in the page. DOM-based (the #
    # part never reaches the server): yes if the page's own script reads the address into a sink.
    page_lower = page.lower()
    reads_address = any("location" in r["source"].lower() or "document" in r["source"].lower()
                        for r in (passive or {}).get("risky_scripts", []))
    for p, s in zip(pieces, scores):
        if p["origin"] == "page":
            p["in_page"] = True
        elif p["xss_type"] == "DOM-based":
            p["in_page"] = True if reads_address else None
        elif page_error or any(p["where"] == f'URL parameter "{n}"' for n in withheld):
            p["in_page"] = None
        else:
            p["in_page"] = len(s["decoded"]) >= 4 and s["decoded"].lower() in page_lower

    findings = [{"location": p["where"], "segment": p["text"][:500], "xss_type": p["xss_type"], "in_page": p["in_page"],
                 "decoded": s["decoded"][:500] if s["encoded"] else "", "label": s["label"],
                 "confidence": s["confidence"], "probability": round(s["probability"], 4)}
                for p, s in zip(pieces, scores) if s["label"] != "safe"]
    attacks = [f for f in findings if f["label"] == "malicious"]
    result = risk.assess([{"decoded": f["decoded"] or f["segment"], "encoded": bool(f["decoded"]),
                           "confidence": f["confidence"], "xss_type": f["xss_type"],
                           "in_page": f["in_page"]} for f in attacks])
    scan_log.add(url, result, len(attacks))
    step("risk+log")
    log.info("  result    %s %s/100, %d attack(s), %d uncertain",
             result["level"], result["score"], len(attacks), len(findings) - len(attacks))
    return jsonify({"url": url, "visited": visit, "final_url": final_url, "not_sent": withheld, "page_error": page_error,
                    "segments_checked": len(pieces),
                    "passive": passive, "findings": findings, "risk": result, "timings_ms": timings})


@app.post("/predict")
def predict():
    text = get_field("text")
    if not text:
        return fail("input", "Send some text to check.", 400)
    return jsonify(model.score([text])[0])


@app.post("/api/learn")
def learn():
    body = request.get_json(silent=True) or {}
    text = clean_text(str(body.get("text", ""))).strip()
    if not text or len(text) > 5000:
        return fail("input", "Enter the attack code to learn (up to 5,000 characters).", 400)
    label = get_label()
    if body.get("validation") is True:         # goes to the held-out new-attack validation set, never trained on
        sid, why = learner.add_validation_sample(text, label)
        if sid is None:
            return fail("input", why, 409)
        db.audit("admin", "validation_sample", {"id": sid, "label": label})
        return jsonify({"validation_sample": sid}), 201
    learner.learn(text, label, "admin")
    db.audit("admin", "learn_sample", {"label": label, "length": len(text)})
    return jsonify({"queued": True}), 202


@app.get("/api/learning/conflicts")
def learning_conflicts():
    """Samples stored with conflicting labels (e.g. from an older version), waiting for a decision."""
    return jsonify(db.conflicts())


@app.post("/api/learning/conflicts/<fingerprint>/resolve")
def learning_resolve(fingerprint):
    n = db.resolve_conflict(fingerprint, get_label())
    return jsonify({"resolved_records": n}) if n else fail("input", "No conflict with this fingerprint.", 404)


@app.get("/api/models")
def models():
    return jsonify({"versions": db.rows("SELECT model_name, version, reason, metrics_json, active, created_at FROM model_versions ORDER BY id DESC"),
                    "behaviour_model": anomaly_detector.metadata()})


@app.get("/api/models/metrics")
def model_metrics():
    """Live numbers of the deployed models for the dashboard (cached until a model or data file changes)."""
    return jsonify(model.report())


@app.get("/api/learning")
def learning():
    return jsonify(learner.status)


@app.get("/api/scans")
def scans():
    return jsonify(scan_log.read())


# ---------------- passive mode ----------------
@app.post("/api/passive")
def passive_only():
    return jsonify(passive_check.check_url(validate_url(get_field("url"))))


@app.get("/api/monitor")
def monitor_latest():
    """?compact=1: one short row per site (what the dashboard table needs) instead of every check's details."""
    return jsonify(monitor.latest_per_site(compact=request.args.get("compact") == "1")
                   | {"status": monitor.status, "site_list_size": len(monitor.build_site_list())})


@app.get("/api/sites")
def sites():
    """All known sites; ?monitored=1 gives only the websites you added to the monitoring list."""
    where = "WHERE monitored=1 AND enabled=1 " if request.args.get("monitored") == "1" else ""
    return jsonify(db.rows("SELECT id, url, domain, site_type, enabled, monitored, scope, tld, country_code, interval_h, "
                           f"next_check_at, schedule_reason FROM sites {where}ORDER BY id"))


@app.post("/api/sites")
def add_site():
    """Add a website to the PASSIVE monitoring list (normal visits only)."""
    body = request.get_json(silent=True) or {}
    site = origin(validate_url(str(body.get("url", ""))), slash=True)
    sid = db.site_id(site, site_type="external")
    with db.tx() as c:
        c.execute("UPDATE sites SET monitored=1, enabled=1 WHERE id=?", (sid,))
        cc = str(body.get("country_code", "")).upper()
        if len(cc) == 2 and cc.isalpha():        # only set from reliable information supplied by the user
            c.execute("UPDATE sites SET country_code=? WHERE id=?", (cc, sid))
    db.audit("user", "site_added_for_monitoring", {"url": site})
    return jsonify(db.one("SELECT id, url, domain, site_type, enabled, monitored, scope, tld, country_code, interval_h FROM sites WHERE id=?", (sid,))), 201


@app.delete("/api/sites/<int:sid>")
def remove_site(sid):
    """Take a website off YOUR passive monitoring list (its grade history is kept)."""
    with db.tx() as c:
        n = c.execute("UPDATE sites SET monitored=0 WHERE id=? AND monitored=1", (sid,)).rowcount
    if not n:
        return fail("input", "This website is not on your monitoring list.", 404)
    db.audit("user", "site_removed_from_monitoring", {"id": sid})
    return "", 204


@app.get("/api/monitor/tranco")
def tranco_get():
    return jsonify(monitor.tranco_info())


@app.post("/api/monitor/tranco")
def tranco_download():
    if monitor.tranco_status["state"] == "downloading":
        return fail("monitor", "The Tranco list is already downloading.", 409)
    monitor.download_tranco_background()
    db.audit("user", "tranco_download", None)
    return jsonify({"started": True}), 202


@app.get("/api/monitor/history")
def monitor_history():
    return jsonify(monitor.history(request.args.get("url", "")))


@app.post("/api/monitor/run")
def monitor_run():
    """A few websites (e.g. one just added) are checked at once, even during a big scheduled run;
    a run of the full site list waits for its turn."""
    urls = (request.get_json(silent=True) or {}).get("urls") or None
    urls = [validate_url(u) for u in urls] if urls else None
    quick = bool(urls) and len(urls) <= monitor.QUICK_CHECK_MAX
    if not quick and monitor.status["running"]:
        return fail("monitor", "A monitoring run is already in progress.", 409)
    db.audit("admin", "monitor_run", {"sites": len(urls) if urls else "full list"})
    threading.Thread(target=lambda: monitor.check_now(urls) if quick else monitor.run_once(urls), daemon=True).start()
    return jsonify({"started": True}), 202


@app.get("/api/disclosures")
def disclosures():
    return jsonify(disclosure.list_all())


@app.post("/api/disclosures/<did>/approve")
def disclosure_approve(did):
    d = disclosure.approve(did)
    return jsonify(d) if d else fail("input", "No such report.", 404)


@app.post("/api/disclosures/<did>/status")
def disclosure_status(did):
    d = disclosure.set_status(did, get_field("status"))
    return jsonify(d) if d else fail("input", "Unknown report or status.", 400)


def _watch_site(value):
    """The origin of one of YOUR sites, as named in a request ("site": its URL)."""
    if not value:
        raise InvalidInput("Name the site the log comes from (\"site\": the site's URL).")
    return origin(validate_url(str(value)), slash=True)


def _site_arg(default=None):
    return origin(request.args["site"], slash=True) if request.args.get("site") else default


@app.get("/api/watch")
def watch():
    sites = attacker_watch.watched_sites()
    site = _site_arg(sites[0] if sites else None)
    w = attacker_watch.get_watch(site) if site in sites else None     # also after a restart (visitors come from the database)
    summary = w.summary() if w else {"visitors": [], "alerts": [], "behaviour_model": anomaly_detector.available()}
    logs = [s["log_path"] for s in attacker_watch.sources() if s["site"] == site]
    return jsonify(summary | {"site": site, "sites": sites, "logs": logs,
                              "incidents": incident_manager.list_incidents(limit=50, site_url=site) if site else []})


@app.get("/api/watch/sources")
def watch_sources():
    return jsonify(attacker_watch.sources())


@app.post("/api/watch/sources")
def watch_source_add():
    """Register the access log of one of your sites: {"site": URL, "log_path": full path of the log file}."""
    site = _watch_site(get_field("site"))
    try:
        return jsonify(attacker_watch.add_source(site, get_field("log_path"))), 201
    except ValueError as e:
        raise InvalidInput(str(e)) from e


@app.delete("/api/watch/sources/<int:source_id>")
def watch_source_remove(source_id):
    return ("", 204) if attacker_watch.remove_source(source_id) else fail("input", "No such log source.", 404)


@app.get("/api/watch/incidents")
def watch_incidents():
    return jsonify(incident_manager.list_incidents(request.args.get("status"), site_url=_site_arg()))


@app.get("/api/watch/incidents/<int:iid>")
def watch_incident(iid):
    i = incident_manager.get(iid)
    return jsonify(i) if i else fail("input", "No such incident.", 404)


@app.post("/api/watch/incidents/<int:iid>/status")
def watch_incident_status(iid):
    i = incident_manager.set_status(iid, get_field("status"))
    return jsonify(i) if i else fail("input", "Unknown incident or status.", 400)


@app.post("/api/watch/ingest")
def watch_ingest():
    body = request.get_json(silent=True) or {}
    site = _watch_site(body.get("site"))
    lines = body.get("lines") or []
    if not isinstance(lines, list) or len(lines) > MAX_UPLOAD_LINES:
        return fail("input", f"Send a list of up to {MAX_UPLOAD_LINES:,} access-log lines.", 400)
    r = attacker_watch.ingest_lines([clean_text(str(x)) for x in lines], site)
    db.audit("admin", "watch_ingest", {"site": site, "lines": len(lines)} | r)
    return jsonify(r | {"site": site})


if __name__ == "__main__":
    log.info("Model loaded: %s", model.is_loaded())
    db.init()                                    # migrations + fingerprint backfill
    log.info("Database ready: %s", db.import_legacy())
    db.backfill_norm_hashes()                    # also covers samples imported from the old log files
    log.info("Validation samples loaded: %s", learner.seed_validation())
    start_daily_refresh()
    attacker_watch.start_all()                   # follow every registered access log
    for warm in (model.report, learner._dataset_skeletons):    # Models tab and "teach the model" answer instantly
        threading.Thread(target=warm, daemon=True, name=f"warm-{warm.__name__}").start()
    if MONITOR_ENABLED:
        monitor.start_daily_monitor()
    app.run(host=API_HOST, port=API_PORT, debug=False)
