"""
Architecture checks: authentication, input validation, database persistence, incidents and the
behaviour model working together.

Run:  python tests/test_architecture.py      (uses a temporary database; starts a stub website itself)
"""
import os
import shutil
import tempfile

from support import StubSite, case, finish

import config                         # noqa: E402
TMP = tempfile.mkdtemp()
config.DB_FILE = os.path.join(TMP, "t.db")
config.SALT_FILE = os.path.join(TMP, "salt.key"); config.OUTBOX_DIR = os.path.join(TMP, "outbox")
import database as db                 # noqa: E402
db.DB_FILE = config.DB_FILE
import attacker_watch                 # noqa: E402
attacker_watch.SALT_FILE = config.SALT_FILE
import anomaly_detector               # noqa: E402
import app as api                     # noqa: E402
import incident_manager as im         # noqa: E402
import monitor                        # noqa: E402
from validation import InvalidInput, validate_url   # noqa: E402



def main():
    stub = StubSite().__enter__()
    B, SITE = stub.url, stub.url + "/"           # the stub website (allowed while the test runs)
    c = api.app.test_client()
    H = {}                                   # no login: requests need no extra headers

    # ---------- no login: every endpoint answers without a token ----------
    case("Learning endpoint works without a token (fails only on the bad label)", c.post("/api/learn", json={"text": "x", "label": 5}).status_code == 400)
    for path in ["/api/watch", "/api/watch/incidents", "/api/models", "/api/disclosures", "/api/scans",
                 "/api/learning", "/api/sites", "/api/learning/conflicts"]:
        case(f"Works without a token: {path}", c.get(path).status_code == 200)
    case("Health and monitor endpoints work", c.get("/health").status_code == 200 and c.get("/api/monitor").status_code == 200)

    # ---------- the scanner: one normal visit, no attack sent ----------
    r = c.post("/scan", json={"url": f"{B}/dom#<img src=x onerror=alert(1)>"}).get_json()
    case("DOM-based XSS is found from the page's own script, without a browser",
         any(f["xss_type"] == "DOM-based" and f["label"] == "malicious" and f["in_page"] for f in r["findings"]), r["findings"])
    r = c.post("/scan", json={"url": f"{B}/?q=a"}).get_json()
    case("Scan answers carry no active-check fields", "probe" not in r and "active_checks" not in r and r["not_sent"] == [], list(r))
    reg = c.post("/api/sites", json={"url": "https://monitored.example/", "permission_verified": True})
    case("Adding a site for monitoring works (normal visits only)", reg.status_code == 201)
    case("Removed endpoints are gone (test targets, approval queue)",
         c.get("/api/test-targets").status_code == 404 and c.get("/api/learning/pending").status_code == 404)

    # ---------- CORS and dashboard ----------
    r = c.get("/health", headers={"Origin": "http://evil.example"})
    case("No CORS header for a foreign origin", "Access-Control-Allow-Origin" not in r.headers)
    r = c.get("/health", headers={"Origin": "http://127.0.0.1:5000"})
    case("CORS header only for the dashboard's own origin", r.headers.get("Access-Control-Allow-Origin") == "http://127.0.0.1:5000")
    case("Dashboard is served by Flask (same origin)", c.get("/").status_code == 200 and b"XSS Shield" in c.get("/").data)
    case("Security headers are sent", c.get("/health").headers.get("X-Frame-Options") == "DENY")

    # ---------- input validation ----------
    for bad in ["", "ftp://x.com", "http://user:pass@x.com/", "http://", "http://x.com/" + "a" * 3000, "http://x.com/\x00"]:
        try:
            validate_url(bad); ok = False
        except InvalidInput:
            ok = True
        case(f"Invalid URL rejected: {bad[:30]!r}", ok)
    case("Scan endpoint rejects a URL with credentials", c.post("/scan", json={"url": f"http://a:b@localhost:{stub.port}/"}).status_code == 400)

    # ---------- database persistence ----------
    monitor.run_once([f"{B}/weak", f"{B}/secure", "http://localhost:9/down"])
    run1 = monitor.load_latest()
    case("Monitoring run stored: 2 scanned, 1 failed", run1["scanned"] == 2 and run1["failed"] == 1, run1)
    failed = next(r for r in run1["results"] if r["site"].endswith("/down"))
    case("Unreachable site is a failed job, not a security finding", "error" in failed and
         not db.rows("SELECT * FROM security_findings f JOIN scan_results r ON r.id=f.scan_id JOIN sites s ON s.id=r.site_id WHERE s.url LIKE '%/down'"))
    case("Findings are stored by category", {r["category"] for r in db.rows("SELECT DISTINCT category FROM security_findings")} >= {"possible_xss", "config_advisory"})
    db._ready.clear()                                       # simulate a restart: new connections, re-init
    case("History survives a restart", monitor.load_latest()["run_id"] == run1["run_id"] and len(monitor.history(f"{B}/weak")) == 1)
    monitor.run_once([f"{B}/weak"])
    case("Second run compares with the previous successful result", len(monitor.history(f"{B}/weak")) == 2)
    shown = {r["site"] for r in c.get("/api/monitor").get_json()["results"]}
    case("Dashboard keeps showing sites from earlier runs (latest result per site)",
         {f"{B}/weak", f"{B}/secure"} <= shown, shown)
    sched = {r["url"]: r for r in db.rows("SELECT url, interval_h, schedule_reason, next_check_at FROM sites")}
    case("Adaptive schedule: weak site (grade F) checked every 6 h", sched[f"{B}/weak"]["interval_h"] == 6, sched[f"{B}/weak"])
    case("Adaptive schedule: failed site retried after 1 h", sched["http://localhost:9/down"]["interval_h"] == 1)
    case("Adaptive schedule: better site keeps the normal 24 h", sched[f"{B}/secure"]["interval_h"] == 24, sched[f"{B}/secure"])
    tr = os.path.join(TMP, "tranco.csv")
    open(tr, "w").write("1,google.com\n2,sbi.co.in\n3,bbc.co.uk\n4,india.gov.in\n5,amazon.in\n")
    monitor.TRANCO_FILE, extras = tr, monitor.EXTRA_SITES_FILE
    monitor.EXTRA_SITES_FILE = os.path.join(TMP, "none.txt")
    g, i_ = monitor.build_site_list(region="GLOBAL"), monitor.build_site_list(region="IN")
    monitor.EXTRA_SITES_FILE = extras
    case("GLOBAL selection takes every domain from the Tranco list, in rank order", g[:5] == ["https://google.com/", "https://sbi.co.in/",
         "https://bbc.co.uk/", "https://india.gov.in/", "https://amazon.in/"], g)
    case("Websites added in the dashboard join the monitoring list after the Tranco sites", g[5:] == ["https://monitored.example/"], g)
    case("IN selection takes only Indian domains", i_[:3] == ["https://sbi.co.in/", "https://india.gov.in/", "https://amazon.in/"], i_)
    site = db.one(f"SELECT scope, tld, country_code FROM sites WHERE url='{B}/weak'")
    case("Sites added by hand are scope MANUAL; country is UNKNOWN, not guessed from the domain",
         site["scope"] == "MANUAL" and site["country_code"] == "UNKNOWN", site)
    c.post("/api/sites", json={"url": "https://shop-three.example/", "country_code": "in"}, headers=H)
    case("Country is only set when the administrator supplies it", db.one("SELECT country_code FROM sites WHERE url='https://shop-three.example/'")["country_code"] == "IN")
    extra = os.path.join(TMP, "extra_sites.txt"); open(extra, "w").write("https://my-own-shop.example/\n")
    monitor.EXTRA_SITES_FILE = extra
    src = monitor.site_sources(region="GLOBAL")
    monitor.EXTRA_SITES_FILE = extras
    case("Sites from data/sites.txt are MANUAL; Tranco sites get the scope", src["https://my-own-shop.example/"] == "MANUAL"
         and src["https://google.com/"] == "GLOBAL", src)
    monitor.run_once([f"{B}/shop"], scope={f"{B}/shop": "MANUAL"})
    case("The scheduler's per-site scope is stored as given", db.one(f"SELECT scope FROM sites WHERE url='{B}/shop'")["scope"] == "MANUAL")
    case("Region selection: GLOBAL accepts any domain, IN only .in",
         monitor.in_region("example.com", "GLOBAL") and not monitor.in_region("example.com", "IN") and monitor.in_region("x.gov.in", "IN"))
    case("Audit trail records actions", c.post("/api/monitor/run", json={"urls": [f"{B}/secure"]}, headers=H).status_code == 202
         and db.one("SELECT * FROM audit_events WHERE action='monitor_run'"))

    # ---------- incidents, duplicates, behaviour model ----------
    log = [f'10.9.9.9 - - [02/Nov/2026:11:00:{i:02d} +0000] "GET /page{i} HTTP/1.1" 404 10 "-" "XSStrike/3.1"' for i in range(25)]
    log += ['10.9.9.9 - - [02/Nov/2026:11:01:00 +0000] "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 10 "-" "XSStrike/3.1"']
    r = c.post("/api/watch/ingest", json={"site": f"{SITE}", "lines": log}, headers=H).get_json()
    case("Ingest parses the log lines", r["parsed"] == 26, r)
    n1 = db.one("SELECT COUNT(*) AS n FROM incidents")["n"]
    ev1 = db.one("SELECT COUNT(*) AS n FROM access_events")["n"]
    rc1 = db.one("SELECT SUM(request_count) AS n FROM visitor_sessions")["n"]
    r2 = c.post("/api/watch/ingest", json={"site": f"{SITE}", "lines": log}, headers=H).get_json()
    case("Re-uploading the same lines: all rejected as duplicates", r2["parsed"] == 0 and r2["duplicates"] == 26, r2)
    case("...no duplicate events stored", db.one("SELECT COUNT(*) AS n FROM access_events")["n"] == ev1)
    case("...visitor statistics not counted again", db.one("SELECT SUM(request_count) AS n FROM visitor_sessions")["n"] == rc1)
    case("...and no duplicate incidents", db.one("SELECT COUNT(*) AS n FROM incidents")["n"] == n1, n1)
    types = {i["incident_type"] for i in im.list_incidents()}
    case("Reconnaissance and XSS-attempt incidents recorded", {"reconnaissance", "xss_attempt"} <= types, types)
    inc = next(i for i in im.list_incidents() if i["incident_type"] == "xss_attempt")
    case("Incident has evidence and an evidence score", im.get(inc["id"])["evidence"] and inc["risk_score"] > 0)
    case("No raw IP address is stored", not db.rows("SELECT * FROM visitor_sessions WHERE session_key LIKE '%10.9.9.9%' OR user_agent LIKE '%10.9.9.9%'"))
    # ---------- multi-site ingestion ----------
    r = c.post("/api/watch/ingest", json={"lines": log}, headers=H)
    case("Ingest without a site is refused", r.status_code == 400)
    r = c.post("/api/watch/ingest", json={"site": "ftp://not-a-website", "lines": log}, headers=H)
    case("Logs for an invalid site address are refused", r.status_code == 400)
    r = c.post("/api/watch/ingest", json={"site": "https://second-site.example/", "lines": log}, headers=H).get_json()
    case("Same lines for YOUR website are that site's own events", r["parsed"] == 26 and r["site"] == "https://second-site.example/", r)
    s1 = db.one(f"SELECT COUNT(*) AS n FROM visitor_sessions v JOIN sites s ON s.id=v.site_id WHERE s.url='{B}/'")["n"]
    s2 = db.one("SELECT COUNT(*) AS n FROM visitor_sessions v JOIN sites s ON s.id=v.site_id WHERE s.url='https://second-site.example/'")["n"]
    case("Visitor sessions are kept separately per site", s1 >= 1 and s2 >= 1, (s1, s2))
    w2 = c.get("/api/watch?site=https://second-site.example/", headers=H).get_json()
    case("Watch view and incidents can be filtered by site", w2["site"] == "https://second-site.example/" and w2["incidents"]
         and all(i["site"] == "https://second-site.example/" for i in w2["incidents"]))
    own = '127.0.0.1 - - [03/Nov/2026:10:00:00 +0000] "GET /p1 HTTP/1.1" 404 1 "-" "Mozilla/5.0 (XSS-Shield scanner; academic project)"'
    spoof = '198.51.100.7 - - [03/Nov/2026:10:00:01 +0000] "GET /admin HTTP/1.1" 404 1 "-" "Mozilla/5.0 (XSS-Shield scanner; academic project)"'
    ro = c.post("/api/watch/ingest", json={"site": f"{SITE}", "lines": [own]}).get_json()
    case("XSS Shield's own local scanner requests are ignored (no false incident)", ro["own_scanner_ignored"] == 1 and ro["parsed"] == 0, ro)
    rs = c.post("/api/watch/ingest", json={"site": f"{SITE}", "lines": [spoof]}).get_json()
    case("...but the same User-Agent from an outside address is still watched", rs["parsed"] == 1 and rs["own_scanner_ignored"] == 0, rs)
    case("Incident status can be changed by the admin",
         c.post(f"/api/watch/incidents/{inc['id']}/status", json={"status": "Investigating"}, headers=H).get_json()["status"] == "Investigating")
    if anomaly_detector.available():
        w = attacker_watch.Watch(persist=False)
        for line in [f'10.1.1.1 - - [02/Nov/2026:12:00:{i:02d} +0000] "GET /p{i} HTTP/1.1" 404 10 "-" "Mozilla/5.0 Chrome/130"' for i in range(30)]:
            w.observe(attacker_watch.parse_line(line))
        v = w.summary()["visitors"][0]
        case("Behaviour model flags a quiet scout with a normal browser", v["anomaly"]["anomalous"], v["anomaly"])
        case("...but an unusual visitor is never 'Attacking' without XSS evidence", v["stage"] != "Attacking", v["stage"])
    else:
        print("SKIP  behaviour model checks (run models/train_behavior.py first)")
    # ---------- self-learning uses a held-out validation set ----------
    import learner, model as mdl
    mfile = os.path.join(TMP, "model_copy.joblib"); shutil.copy(learner.MODEL_FILE, mfile)
    learner.MODEL_FILE = mfile; mdl.MODEL_FILE = mfile; mdl.reload()
    learner.BASELINE_FILE = os.path.join(TMP, "baseline.json")
    batch = [("<details open ontoggle=prompt(7)>", 1, "test"), ("<svg><animate onbegin=prompt(8) attributeName=x>", 1, "test"),
             ("<marquee onstart=prompt(9)>", 1, "test")]
    rep = learner.update_model(batch)
    seeded = db.rows("SELECT label, COUNT(*) AS n FROM learning_samples WHERE source='validation_set' GROUP BY label")
    case("Hand-written balanced validation set is loaded (attacks AND normal code)", len(seeded) == 2 and all(r["n"] >= 10 for r in seeded), seeded)
    case("Every 3rd sample of a batch goes to the validation set, not to training", rep["validation_added"] == 1 and rep["samples"] == 2, rep)
    v = db.sample_by_text(batch[2][0])
    case("Held-out sample is stored as validation and was never trained on", v and v["status"] == "validation")
    case("Promotion is judged per class: attacks caught AND normal code passed",
         "attacks caught" in rep["validation"] and "normal passed" in rep["validation"], rep["validation"])
    # ---------- duplicates can never contaminate the validation set ----------
    learned = db.sample_by_text(batch[0][0])
    r = c.post("/api/learn", json={"text": batch[0][0], "label": 1, "validation": True}, headers=H)
    case("An already-trained sample cannot be added to the validation set", r.status_code == 409 and
         db.sample_by_text(batch[0][0])["status"] == learned["status"], r.get_json())
    dup_batch = [("<b onclick=alert(31)>a</b>", 1, "t"), ("<b onclick=alert(32)>b</b>", 1, "t"), (batch[0][0], 1, "t")]
    learner.update_model(dup_batch)
    case("A trained sample in the held-out position is NOT moved into validation", db.sample_by_text(batch[0][0])["status"] == learned["status"])
    rep3 = learner.update_model([(batch[2][0], 1, "t")])
    case("A validation sample submitted for training is rejected", "already in the validation set" in rep3.get("rejected", []), rep3)
    rep4 = learner.update_model([("<i onmouseover=alert(33)>z</i>", 1, "t"), ("<i onmouseover=alert(33)>z</i>", 0, "t")])
    case("Contradictory labels in one batch are rejected", rep4.get("rejected", []).count("contradictory labels in the same batch") == 2, rep4)
    # ---------- minimum validation accuracy is enforced ----------
    saved_min = learner.MIN_VALIDATION_ACC
    learner.MIN_VALIDATION_ACC = 1.01
    rep5 = learner.update_model([("<p onclick=alert(41)>q</p>", 1, "t")])
    learner.MIN_VALIDATION_ACC = saved_min
    case("Candidate below the minimum validation accuracy is not promoted", not rep5["kept"] and not rep5["validation_passed"], rep5["validation"])
    # ---------- already learned samples and encoded copies ----------
    lr = db.one("SELECT * FROM learning_samples WHERE status='learned' ORDER BY id LIMIT 1")
    if lr is None:                              # make sure one learned sample exists for this check
        sid, _ = db.add_learning_sample("<u onmouseover=alert(42)>k</u>", 1, "t", "learned"); lr = db.one("SELECT * FROM learning_samples WHERE id=?", (sid,))
    rep6 = learner.update_model([(lr["text"], lr["label"], "again")])
    after = db.one("SELECT * FROM learning_samples WHERE id=?", (lr["id"],))
    case("An already learned sample is skipped and keeps its status and history",
         "already learned" in rep6.get("rejected", []) and after["status"] == "learned" and after["updated_at"] == lr["updated_at"], rep6.get("rejected"))
    import urllib.parse
    enc = urllib.parse.quote(lr["text"])
    case("An ENCODED copy of a learned sample is recognised as the same sample", db.sample_by_text(enc) and db.sample_by_text(enc)["id"] == lr["id"])
    r = c.post("/api/learn", json={"text": enc, "label": 1, "validation": True}, headers=H)
    case("...and cannot be added to the validation set", r.status_code == 409, r.get_json())
    vt = db.one("SELECT text FROM learning_samples WHERE status='validation' ORDER BY id LIMIT 1")["text"]
    rep7 = learner.update_model([(urllib.parse.quote(vt), 1, "t")])
    case("An encoded copy of a validation sample is rejected for training", "already in the validation set" in rep7.get("rejected", []), rep7.get("rejected"))
    # ---------- conservative duplicate fingerprint ----------
    rep8 = learner.update_model([("var p = 'foo/bar';", 0, "t"), ("var p = 'foobar';", 0, "t")])
    case("Different inputs (foo/bar vs foobar) are NOT treated as duplicates",
         not db.norm_hash("foo/bar") == db.norm_hash("foobar") and rep8["samples"] == 2 and not rep8.get("rejected"), rep8)
    case("Quotes, digits and case are kept by the duplicate fingerprint",
         db.norm_hash('"a b"') != db.norm_hash('"ab"') and db.norm_hash("alert(1)") != db.norm_hash("alert(2)")
         and db.norm_hash("<IMG>") != db.norm_hash("<img>"))
    case("Whitespace differences are preserved while real encodings still match",
         db.norm_hash("a   b") != db.norm_hash("a b") and db.norm_hash("%3Cb%3E") == db.norm_hash("<b>"))
    # ---------- lone surrogates from JSON never break storage (pandas 3 + pyarrow, SQLite) ----------
    r = c.post("/api/learn", json={"text": "<b onclick=x()>\ud800</b>", "label": 1, "validation": True}, headers=H)
    case("Learning API accepts text with a lone surrogate (stored as valid Unicode)", r.status_code in (201, 409), r.get_json())
    r = c.post("/scan", json={"url": f"{B}/?q=\ud800<script>alert(1)</script>"})
    case("Scan with a lone surrogate in the URL works", r.status_code == 200, r.get_json())
    r = c.post("/api/watch/ingest", json={"site": f"{SITE}", "lines": [
        '10.3.3.3 - - [03/Nov/2026:10:00:00 +0000] "GET /?q=\ud800 HTTP/1.1" 200 1 "-" "Mozilla/5.0"']}, headers=H)
    case("Log ingest with a lone surrogate works", r.status_code == 200, r.get_json())
    all_text = [x["text"] for x in db.rows("SELECT text FROM learning_samples")]
    case("Everything stored in the database is valid UTF-8", all(t.encode("utf-8") for t in all_text))
    # ---------- duplicates are stopped in the database layer itself ----------
    a_id, a_new = db.add_learning_sample("<b>hello</b>", 0, "t", "pending")
    b_id, b_new = db.add_learning_sample("%3Cb%3Ehello%3C/b%3E", 0, "t", "pending")
    case("Encoded copy is NOT inserted as a second record", a_new and not b_new and a_id == b_id and
         db.one("SELECT COUNT(*) AS n FROM learning_samples WHERE norm_hash=?", (db.norm_hash("<b>hello</b>"),))["n"] == 1)
    try:
        db.add_learning_sample("&lt;b&gt;hello&lt;/b&gt;", 1, "t", "pending"); contra = False
    except db.ContradictoryLabel:
        contra = True
    case("Contradictory label for the same sample is rejected by the database layer", contra)
    import threading as th
    txt = "<span onmouseenter=prompt(62)>c</span>"
    errs = []
    def ins(i):
        try:
            db.add_learning_sample(txt if i % 2 else urllib.parse.quote(txt), 1, "t", "pending")
        except Exception as e:
            errs.append(repr(e))
    ts = [th.Thread(target=ins, args=(i,)) for i in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    case("8 simultaneous inserts of one sample (plain and encoded) give exactly one record", not errs and
         db.one("SELECT COUNT(*) AS n FROM learning_samples WHERE norm_hash=?", (db.norm_hash(txt),))["n"] == 1, errs)
    # ---------- the duplicate fingerprint applies no lossy cleanup ----------
    case("Comments are kept: foo/**/bar is not foobar", db.norm_hash("foo/**/bar") != db.norm_hash("foobar"))
    case("Null bytes are kept", db.norm_hash("a\x00b") != db.norm_hash("ab"))
    case("String joins are kept: 'al'+'ert' is not 'alert'", db.norm_hash("'al'+'ert'") != db.norm_hash("'alert'"))
    from decoder import try_decode
    case("Detection decoding is unchanged (still removes comments for the model)", try_decode("<scr/**/ipt>") != "<scr/**/ipt>")
    # ---------- upgrade: old rows without fingerprints are backfilled before seeding ----------
    up = os.path.join(TMP, "upgrade.db"); vfile = os.path.join(TMP, "val.csv")
    db.DB_FILE = up; db._ready.discard(up)
    db.init(up)
    old_text = "<img src=x onerror=prompt(555)>"
    with db.tx(up) as cx:                       # a learned sample from an older version: no fingerprint
        cx.execute("INSERT INTO learning_samples (text_hash, norm_hash, text, label, source, status, created_at, updated_at) "
                   "VALUES (?, NULL, ?, 1, 'old', 'learned', ?, ?)", (db.text_hash(old_text), old_text, db.now(), db.now()))
    db._ready.discard(up); db.init(up)          # restart: init() backfills
    case("Upgrade: init() fills in missing fingerprints", db.one("SELECT norm_hash FROM learning_samples WHERE text=?", (old_text,), up)["norm_hash"])
    import pandas as pd
    pd.DataFrame({"text": [urllib.parse.quote(old_text)], "label": [1], "note": ["encoded copy"]}).to_csv(vfile, index=False)
    saved_vf, learner.VALIDATION_FILE = learner.VALIDATION_FILE, vfile
    added = learner.seed_validation()
    learner.VALIDATION_FILE = saved_vf
    case("Upgrade: an encoded copy of an old learned sample does NOT enter validation at seeding", added == 0, added)
    # ---------- old databases with duplicate / conflicting records (the reviewer's scenario) ----------
    with db.tx(up) as cx:
        for t, lab, st in [("foo", 0, "learned"), ("%66oo", 1, "pending"),                      # conflicting labels
                           ("<q onclick=prompt(81)>v</q>", 1, "validation"),
                           ("%3Cq%20onclick%3Dprompt(81)%3Ev%3C/q%3E", 1, "validation")]:       # same-label copy
            cx.execute("INSERT INTO learning_samples (text_hash, norm_hash, text, label, source, status, created_at, updated_at) "
                       "VALUES (?, NULL, ?, ?, 'old', ?, ?, ?)", (db.text_hash(t), t, lab, st, db.now(), db.now()))
    db.DB_FILE = up; db._ready.discard(up); db.init(up)          # restart: backfill + duplicate audit
    grp = db.rows("SELECT text, conflict FROM learning_samples WHERE norm_hash=?", (db.norm_hash("foo"),))
    case("Upgrade audit flags BOTH conflicting records (foo / %66oo) for review", len(grp) == 2 and all(r["conflict"] for r in grp), grp)
    copy = db.one("SELECT duplicate_of FROM learning_samples WHERE text='%3Cq%20onclick%3Dprompt(81)%3Ev%3C/q%3E'")
    case("Upgrade audit marks the same-label copy as a duplicate (kept, not deleted)", copy and copy["duplicate_of"])
    try:
        db.add_learning_sample("foo", 0, "t", "pending"); blocked = False
    except db.ContradictoryLabel:
        blocked = True
    case("Submitting foo with label 0 is refused while ANY matching record conflicts", blocked)
    rb = learner._clean_batch([("foo", 0, "t")])[1]
    case("Learner also rejects it, with the review reason", rb and "administrator review" in rb[0][1], rb)
    cf = c.get("/api/learning/conflicts", headers=H).get_json()
    case("Conflicts are listed for the administrator", any(g["fingerprint"] == db.norm_hash("foo") for g in cf), cf)
    rr = c.post(f"/api/learning/conflicts/{db.norm_hash('foo')}/resolve", json={"label": 0}, headers=H)
    after = {r["text"]: r for r in db.rows("SELECT text, status, conflict FROM learning_samples WHERE norm_hash=?", (db.norm_hash("foo"),))}
    case("Resolving keeps the wrong-label record as 'discarded' (nothing deleted)", rr.status_code == 200 and
         after["%66oo"]["status"] == "discarded" and after["foo"]["conflict"] == 0, after)
    case("After resolving, foo with label 0 is the existing record again", db.add_learning_sample("foo", 0, "t", "pending")[1] is False)
    vcount = db.one("SELECT COUNT(*) AS n FROM learning_samples WHERE status='validation' AND conflict=0 AND duplicate_of IS NULL "
                    "AND norm_hash=?", (db.norm_hash("<q onclick=prompt(81)>v</q>"),))["n"]
    case("A duplicated validation sample counts only once", vcount == 1, vcount)
    # ---------- the fingerprint makes no lossy conversions ----------
    for a_, b_ in [("String.fromCharCode(0)", "''"), ("\\x00", ""), ("%ff", "%fe"), ("%c0%bc", "<"),
                   ("atob('w6k=')", "'\u00e9'"), ("&#0;", "&#xfffd;")]:
        case(f"No false duplicate: {a_!r} vs {b_!r}", db.norm_hash(a_) != db.norm_hash(b_))
    case("Real encodings still match (URL, double URL, HTML references)", db.norm_hash("%253Cb%253E") == db.norm_hash("<b>")
         == db.norm_hash("&lt;b&gt;"))
    db.DB_FILE = config.DB_FILE
    ds = __import__("pandas").read_csv(config.DATASET).text.iloc[0]
    r = c.post("/api/learn", json={"text": "  " + ds.upper() + " ", "label": 1, "validation": True}, headers=H)
    case("A variant of a dataset sample cannot become a validation sample", r.status_code == 409, r.get_json())

    stub.__exit__(); shutil.rmtree(TMP, ignore_errors=True)
    finish()


if __name__ == "__main__":
    main()
