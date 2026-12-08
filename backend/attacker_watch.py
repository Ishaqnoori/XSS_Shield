"""
Attacker Watch: spots attackers who are SCOUTING and TESTING a website before the real attack,
by reading the site's own access log (Apache/Nginx "combined" or "common" format). Nothing is sent
anywhere. Register a site and its log file in the dashboard (followed live), or upload log lines.

Each visitor (IP address + browser) moves through stages, checked over a 10-minute window:
  Normal     nothing unusual
  Scouting   scanner tool in the User-Agent, OR > 30 requests/min, OR > 20 different pages in 2 min,
             OR >= 50% "not found" answers (10+ requests), OR sensitive paths (/admin, /.git, ...)
  Testing    3+ test-like inputs on the SAME parameter (special characters, encoding, small changes)
             that are not confident attacks yet
  Attacking  any input the XSS model classifies as malicious
An alert is raised every time a visitor moves to a higher stage - the warning comes BEFORE the attack.

Hybrid detection: the rules above decide the stage. In addition, a behaviour model (Isolation
Forest, anomaly_detector.py) scores every visitor session; an unusual session with no rule
evidence is recorded as "unusual behaviour", and an unusual session WITH rule evidence raises the
severity. A visitor is only ever "Attacking" when there is real XSS evidence.

Privacy: IP addresses are never stored or shown; a visitor is identified by a salted hash of
IP + User-Agent. Sessions, incidents and evidence are stored in the database, so they survive restarts.

Self-test:  python attacker_watch.py /var/log/nginx/access.log
"""
import hashlib
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime
from urllib.parse import parse_qsl, urlsplit

import anomaly_detector
import database as db
import incident_manager as im
from behavior_features import session_features
from config import SALT_FILE, WATCH_POLL_S

LINE = re.compile(r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<target>\S+)[^"]*" (?P<status>\d{3}) \S+(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
SCANNERS = re.compile(r"xsstrike|sqlmap|nikto|nuclei|burp|owasp zap|zaproxy|acunetix|wfuzz|ffuf|gobuster|dirbuster|nessus|w3af|arachni|python-requests|curl/", re.I)
SENSITIVE = re.compile(r"^/(admin|wp-admin|wp-login|phpmyadmin|\.git|\.env|config|backup|server-status|robots\.txt)", re.I)
# /.well-known/security.txt is NOT here: it exists to be read (RFC 9116), so reading it is not scouting.
TEST_CHARS = re.compile(r"[<>\"'`]|%3c|%3e|%22|%27|&#|\\x[0-9a-f]{2}|\\u00", re.I)
WINDOW_S = 600
STAGES = ["Normal", "Scouting", "Testing", "Attacking"]


def parse_line(line):
    m = LINE.match(line.strip())
    if not m:
        return None
    d = m.groupdict()
    d["ref"], d["ua"] = d["ref"] or "", d["ua"] or ""          # the "common" format has no referrer / browser
    try:
        d["ts"] = datetime.strptime(d["time"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        d["ts"] = time.time()
    parts = urlsplit(d["target"])
    d["path"], d["params"] = parts.path, parse_qsl(parts.query, keep_blank_values=True)
    d["status"] = int(d["status"])
    d["fingerprint"] = hashlib.sha256(line.strip().encode("utf-8", "replace")).hexdigest()   # identifies this exact log line
    return d


def _scorer():
    """XSS model if it is available, otherwise a strict rule (so the watch still works without a model)."""
    try:
        import model
        model.load()
        return lambda vals: [r["label"] == "malicious" for r in model.score(vals)]
    except Exception:
        rule = re.compile(r"<\s*script|\bon[a-z]+\s*=|javascript:", re.I)
        from decoder import try_decode
        return lambda vals: [bool(rule.search(try_decode(v))) for v in vals]


def _salt():
    if not os.path.exists(SALT_FILE):
        os.makedirs(os.path.dirname(SALT_FILE), exist_ok=True)
        with open(SALT_FILE, "w") as f:
            f.write(secrets.token_hex(16))
    return open(SALT_FILE).read().strip()


OWN_SCANNER_UA = "XSS-Shield scanner"
LOCAL_IPS = ("127.0.0.1", "::1", "localhost")


def _own_scanner(e):
    """A request made by XSS Shield itself (passive monitor, scanner) from this computer.
    Both must hold: the scanner's User-Agent AND a local address, so an attacker who copies the
    User-Agent from the internet is still watched."""
    return OWN_SCANNER_UA in e.get("ua", "") and e.get("ip", "") in LOCAL_IPS


class Watch:
    def __init__(self, site_url=None, persist=True):
        self.visitors, self.alerts = {}, []
        self._seen = set()                     # fingerprints already processed (in memory)
        self.duplicates = 0
        self.own_requests = 0                  # XSS Shield's own scanner requests, not counted as visitors
        self._is_attack = _scorer()
        self._lock = threading.Lock()
        self.persist = persist = persist and site_url is not None      # only a named site is saved
        self._salt = _salt()
        self.site_url = site_url
        self.site_id = db.site_id(site_url, site_type="own") if persist else None

    def _visitor(self, ip, ua):
        key = hashlib.sha256(f"{self._salt}|{ip}|{ua}".encode()).hexdigest()[:24]
        if key not in self.visitors:
            sid = None
            if self.persist:
                with db.tx() as c:
                    c.execute("INSERT OR IGNORE INTO visitor_sessions (site_id, session_key, user_agent) VALUES (?,?,?)",
                              (self.site_id, key, ua[:200]))
                    row = c.execute("SELECT id, current_stage FROM visitor_sessions WHERE site_id=? AND session_key=?",
                                    (self.site_id, key)).fetchone()
                    sid, stage = row["id"], row["current_stage"]
            self.visitors[key] = {"visitor": "visitor-" + key[:8], "key": key, "session_id": sid, "user_agent": ua,
                                  "stage": stage if self.persist else "Normal", "requests": [], "first_seen": None,
                                  "last_seen": None, "evidence": [], "targets": {}, "timeline": [], "anomaly": None,
                                  "total": 0}
        return self.visitors[key]

    def _evidence(self, v, stage, rule, why, ts):
        if STAGES.index(stage) > STAGES.index(v["stage"]):
            v["stage"] = stage
            v["timeline"].append({"time": ts, "stage": stage, "why": why})
            self.alerts.append({"time": ts, "visitor": v["visitor"], "stage": stage, "why": why,
                                "target": max(v["targets"], key=v["targets"].get) if v["targets"] else None})
        if why not in v["evidence"]:
            v["evidence"].append(why)
        if self.persist:
            strong = bool(v["anomaly"] and v["anomaly"]["anomalous"]) and stage in ("Scouting", "Testing")
            im.record(self.site_id, v["session_id"], im.TYPE_OF_STAGE[stage], rule, why,
                      severity="Medium" if strong and stage == "Scouting" else None)

    def observe(self, e):
        """Process one log line. Returns False if this exact line was already processed (duplicate)."""
        if _own_scanner(e):                  # XSS Shield's own checks of this site (monitor, scanner)
            self.own_requests += 1
            return False
        with self._lock:
            fp = e.get("fingerprint")
            if fp and fp in self._seen:
                self.duplicates += 1
                return False
            v = self._visitor(e["ip"], e["ua"])
            if self.persist and fp:            # the database is the authority, also across restarts
                with db.tx() as c:
                    cur = c.execute("INSERT OR IGNORE INTO access_events (site_id, session_id, timestamp, method, path, status_code, "
                                    "parameter_count, fingerprint) VALUES (?,?,?,?,?,?,?,?)",
                                    (self.site_id, v["session_id"], e["ts"], e["method"], e["path"][:300], e["status"], len(e["params"]), fp))
                    if cur.rowcount == 0:
                        self._seen.add(fp); self.duplicates += 1
                        return False
            if fp:
                self._seen.add(fp)
            v["first_seen"] = v["first_seen"] or e["ts"]; v["last_seen"] = e["ts"]; v["total"] += 1
            v["requests"].append(e)
            v["requests"] = [r for r in v["requests"] if e["ts"] - r["ts"] <= WINDOW_S]
            recent = v["requests"]
            # ---- rule engine: scouting ----
            if SCANNERS.search(e["ua"]):
                self._evidence(v, "Scouting", "scanner_user_agent", f"scanner tool in User-Agent: {e['ua'][:40]}", e["ts"])
            if SENSITIVE.search(e["path"]):
                self._evidence(v, "Scouting", "sensitive_path", f"sensitive path requested: {e['path']}", e["ts"])
            last_min = [r for r in recent if e["ts"] - r["ts"] <= 60]
            if len(last_min) > 30:
                self._evidence(v, "Scouting", "request_rate", "more than 30 requests in one minute", e["ts"])
            paths_2min = {r["path"] for r in recent if e["ts"] - r["ts"] <= 120}
            if len(paths_2min) > 20:
                self._evidence(v, "Scouting", "many_pages", "more than 20 different pages in 2 minutes", e["ts"])
            if len(recent) >= 10 and sum(r["status"] == 404 for r in recent) / len(recent) >= 0.5:
                self._evidence(v, "Scouting", "not_found_ratio", "half or more of the requests were 'not found'", e["ts"])
            # ---- rule engine: testing / attacking ----
            values = [(k, val) for k, val in e["params"] if val]
            if values:
                attack = self._is_attack([val for _, val in values])
                for (k, val), bad in zip(values, attack):
                    target = f"{e['path']}?{k}="
                    if bad:
                        v["targets"][target] = v["targets"].get(target, 0) + 1
                        self._evidence(v, "Attacking", "xss_payload", f"XSS payload sent to {target}: {val[:60]}", e["ts"])
                    elif TEST_CHARS.search(val):
                        v["targets"][target] = v["targets"].get(target, 0) + 1
                        tests = {val2 for r in recent for k2, val2 in r["params"] if k2 == k and TEST_CHARS.search(val2)}
                        if len(tests) >= 3:
                            self._evidence(v, "Testing", "test_inputs", f"3 or more different test inputs on {target}", e["ts"])
            # ---- behaviour model ----
            feats = session_features(recent, e["ts"])
            a = anomaly_detector.score(feats)
            if a is not None:            # unusual only if unusual on 2 consecutive requests, after 3+ requests
                streak = v.get("streak", 0) + 1 if a["anomalous"] else 0
                v["streak"] = streak
                a["anomalous"] = streak >= 2 and len(recent) >= 3
            v["anomaly"] = a
            if v["anomaly"] and v["anomaly"]["anomalous"] and self.persist and v["stage"] == "Normal":
                im.record(self.site_id, v["session_id"], "unusual_behaviour", "behaviour_anomaly",
                          "session behaviour differs from normal visitors (Isolation Forest)", confidence=v["anomaly"]["score"])
            if self.persist:
                target = max(v["targets"], key=v["targets"].get) if v["targets"] else None
                # request_count is the number of DISTINCT log lines seen for this visitor
                with db.tx() as c:
                    c.execute("UPDATE visitor_sessions SET first_seen=COALESCE(first_seen, ?), last_seen=?, request_count=request_count+1, "
                              "current_stage=?, anomaly_score=?, anomalous=?, likely_target=?, features_json=? WHERE id=?",
                              (v["first_seen"], e["ts"], v["stage"], (v["anomaly"] or {}).get("score"),
                               int(bool(v["anomaly"] and v["anomaly"]["anomalous"])), target, str(feats), v["session_id"]))
            return True

    def _stored_visitors(self, skip, limit=200):
        """Visitors saved in the database but not seen since this server started (after a restart the log
        is not read again), so the Visitors list survives restarts like the incidents do."""
        if not self.persist:
            return []
        evidence = {}
        for r in db.rows("SELECT i.session_id, e.evidence FROM incident_evidence e JOIN incidents i ON i.id=e.incident_id "
                         "WHERE i.site_id=? ORDER BY e.id", (self.site_id,)):
            evidence.setdefault(r["session_id"], []).append(r["evidence"])
        rows = db.rows("SELECT id, session_key, user_agent, first_seen, last_seen, request_count, current_stage, anomaly_score, "
                       "anomalous, likely_target FROM visitor_sessions WHERE site_id=? ORDER BY last_seen DESC LIMIT ?", (self.site_id, limit))
        return [{"visitor": "visitor-" + r["session_key"][:8], "user_agent": r["user_agent"] or "", "stage": r["current_stage"],
                 "first_seen": r["first_seen"], "last_seen": r["last_seen"], "evidence": evidence.get(r["id"], []), "timeline": [],
                 "anomaly": None if r["anomaly_score"] is None else {"score": r["anomaly_score"], "anomalous": bool(r["anomalous"])},
                 "likely_target": r["likely_target"], "requests_in_window": 0, "requests_total": r["request_count"]}
                for r in rows if r["session_key"] not in skip]

    def summary(self):
        with self._lock:
            out = []
            for v in self.visitors.values():
                out.append({k: v[k] for k in ("visitor", "user_agent", "stage", "first_seen", "last_seen", "evidence", "timeline", "anomaly")}
                           | {"likely_target": max(v["targets"], key=v["targets"].get) if v["targets"] else None,
                              "requests_in_window": len(v["requests"]), "requests_total": v["total"]})
            out += self._stored_visitors({v["key"] for v in self.visitors.values()})
            out.sort(key=lambda x: (-STAGES.index(x["stage"]), -(x["last_seen"] or 0)))
            return {"visitors": out, "alerts": list(self.alerts), "behaviour_model": anomaly_detector.available(),
                    "duplicates_rejected": self.duplicates, "own_scanner_requests_ignored": self.own_requests}


def feed(watch, lines):
    """Parse access-log lines into one Watch. Returns the counts of new, duplicate and own-scanner lines."""
    n = dup = own = 0
    for line in lines:
        e = parse_line(line)
        if not e:
            continue
        if _own_scanner(e):
            own += 1; watch.own_requests += 1
        elif watch.observe(e):
            n += 1
        else:
            dup += 1
    return {"parsed": n, "duplicates": dup, "own_scanner_ignored": own}


def analyze_file(path, persist=False):
    w = Watch(persist=persist)
    with open(path, encoding="utf-8", errors="replace") as f:
        feed(w, f)
    return w


# ---------------- registered sites: live log files and uploads ----------------
watches = {}                 # site origin URL -> its Watch (own visitor sessions, incidents and fingerprints)
_followers = {}              # absolute log path -> Event that stops following it
_lock = threading.Lock()


def get_watch(site_url):
    with _lock:
        if site_url not in watches:
            watches[site_url] = Watch(site_url)
        return watches[site_url]


def follow(path, site_url, every_s=None):
    """Follow one access log live. The read position is saved in the database, so after a restart the
    same lines are not processed again; a log that shrinks (rotated or cleared) is read from the start."""
    path = os.path.abspath(path)
    with _lock:
        if path in _followers:
            return
        stop = _followers[path] = threading.Event()
    w, key, every_s = get_watch(site_url), "watch_offset:" + path, every_s or WATCH_POLL_S

    def loop():
        pos = int(db.kv_get(key, "0"))
        while not stop.is_set():
            try:
                if os.path.exists(path):
                    pos = 0 if os.path.getsize(path) < pos else pos
                    with open(path, encoding="utf-8", errors="replace") as f:
                        f.seek(pos)
                        feed(w, f)
                        pos = f.tell()
                    db.kv_set(key, pos)
            except OSError:
                pass
            stop.wait(every_s)
    threading.Thread(target=loop, daemon=True, name=f"attacker-watch:{path}").start()


def unfollow(path):
    stop = _followers.pop(os.path.abspath(path), None)
    if stop:
        stop.set()


_SOURCE_SQL = "SELECT w.id, s.url AS site, w.log_path, w.created_at FROM watch_sources w JOIN sites s ON s.id=w.site_id"


def sources():
    """Registered log files, each with the site it belongs to."""
    return db.rows(_SOURCE_SQL + " ORDER BY w.id")


def add_source(site_url, log_path):
    """Register the access log of one of YOUR sites and start following it. Raises ValueError."""
    path = os.path.abspath(os.path.expanduser(str(log_path).strip().strip('"')))
    if not os.path.isfile(path):
        raise ValueError(f"There is no log file at {path}. Give the full path of the site's access log.")
    with db.tx() as c:
        sid = db.site_id(site_url, site_type="own", con=c)
        c.execute("UPDATE sites SET site_type='own', enabled=1 WHERE id=?", (sid,))
        c.execute("INSERT OR IGNORE INTO watch_sources (site_id, log_path, created_at) VALUES (?,?,?)", (sid, path, db.now()))
        row = dict(c.execute(_SOURCE_SQL + " WHERE w.log_path=?", (path,)).fetchone())
    if row["site"] != site_url:
        raise ValueError(f"This log file is already registered for {row['site']}.")
    follow(path, site_url)
    db.audit("user", "watch_source_added", row)
    return row


def remove_source(source_id):
    """Stop following a log file. Visitors and incidents already found are kept."""
    row = db.one(_SOURCE_SQL + " WHERE w.id=?", (source_id,))
    if not row:
        return False
    with db.tx() as c:
        c.execute("DELETE FROM watch_sources WHERE id=?", (source_id,))
    unfollow(row["log_path"])
    db.audit("user", "watch_source_removed", row)
    return True


def start_all():
    """Follow every registered log file (called once when XSS Shield starts)."""
    for s in sources():
        follow(s["log_path"], s["site"])


def watched_sites():
    """Sites with a registered log or uploaded lines, for the dashboard's site list."""
    own = db.rows("SELECT url FROM sites WHERE site_type='own' AND enabled=1 AND "
                  "(id IN (SELECT site_id FROM watch_sources) OR id IN (SELECT site_id FROM visitor_sessions))")
    return sorted({r["url"] for r in own} | set(watches))


def ingest_lines(lines, site_url):
    """Feed access-log lines uploaded for one of your sites into that site's Watch."""
    with db.tx() as c:
        c.execute("UPDATE sites SET site_type='own', enabled=1 WHERE id=?", (db.site_id(site_url, site_type="own", con=c),))
    return feed(get_watch(site_url), lines)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Usage: python attacker_watch.py <access log file>")
    for v in analyze_file(sys.argv[1]).summary()["visitors"]:
        an = v["anomaly"] or {}
        print(f"{v['stage']:10} {v['visitor']:17} anomaly={an.get('score', '-')!s:8} target={v['likely_target']}  ua={v['user_agent'][:40]}")
        for t in v["timeline"]:
            print(f"   -> {t['stage']:10} {t['why']}")
