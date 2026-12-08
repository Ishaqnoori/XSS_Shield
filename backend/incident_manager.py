"""
Incidents for Attacker Watch, stored in the database with the evidence behind them.

  incident_type    reconnaissance (Scouting) | probing (Testing) | xss_attempt (Attacking)
                   | unusual_behaviour (behaviour model only)
One incident per visitor session and type (UNIQUE constraint), so reading the same log twice
never creates duplicates; new evidence is added to the existing incident.

The risk score R = sum(w_i * e_i) adds up the weights of the evidence; it is an evidence score,
not a probability that an attack is happening.
"""
import database as db

TYPE_OF_STAGE = {"Scouting": "reconnaissance", "Testing": "probing", "Attacking": "xss_attempt"}
SEVERITY = {"reconnaissance": "Low", "probing": "Medium", "xss_attempt": "High", "unusual_behaviour": "Low"}
WEIGHTS = {"scanner_user_agent": 2.0, "sensitive_path": 1.5, "request_rate": 1.0, "many_pages": 1.0, "not_found_ratio": 1.0,
           "test_inputs": 2.0, "xss_payload": 4.0, "behaviour_anomaly": 1.0}
STATUSES = ("Open", "Investigating", "Closed")


def record(site_id, session_id, incident_type, rule, evidence, confidence=None, severity=None):
    sev = severity or SEVERITY[incident_type]
    with db.tx() as c:
        c.execute("INSERT INTO incidents (site_id, session_id, incident_type, severity, confidence, summary, created_at, updated_at) "
                  "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(session_id, incident_type) DO UPDATE SET updated_at=excluded.updated_at, "
                  "severity=CASE WHEN excluded.severity='High' THEN 'High' ELSE incidents.severity END",
                  (site_id, session_id, incident_type, sev, confidence, evidence[:300], db.now(), db.now()))
        iid = c.execute("SELECT id FROM incidents WHERE session_id=? AND incident_type=?", (session_id, incident_type)).fetchone()["id"]
        c.execute("INSERT OR IGNORE INTO incident_evidence (incident_id, rule_name, evidence, weight, created_at) VALUES (?,?,?,?,?)",
                  (iid, rule, evidence[:500], WEIGHTS.get(rule, 1.0), db.now()))
        return iid


def risk_score(incident_id):
    r = db.one("SELECT SUM(weight) AS s FROM (SELECT DISTINCT rule_name, weight FROM incident_evidence WHERE incident_id=?)", (incident_id,))
    return round(r["s"] or 0.0, 2)


def list_incidents(status=None, limit=200, site_url=None):
    sql = ("SELECT i.*, s.url AS site, v.session_key, v.user_agent, v.likely_target, v.anomaly_score FROM incidents i "
           "JOIN visitor_sessions v ON v.id=i.session_id JOIN sites s ON s.id=i.site_id")
    cond, args = ["s.enabled=1"], ()                  # sites that were removed (e.g. the old demo) are not listed
    if status:
        cond.append("i.status=?"); args += (status,)
    if site_url:
        cond.append("s.url=?"); args += (site_url,)
    sql += " WHERE " + " AND ".join(cond)
    out = db.rows(sql + " ORDER BY i.updated_at DESC, i.id DESC LIMIT ?", args + (limit,))
    for i in out:
        i["visitor"] = "visitor-" + i.pop("session_key")[:8]
        i["risk_score"] = risk_score(i["id"])
    return out


def get(incident_id):
    i = db.one("SELECT * FROM incidents WHERE id=?", (incident_id,))
    if i:
        i["evidence"] = db.rows("SELECT rule_name, evidence, weight, created_at FROM incident_evidence WHERE incident_id=? ORDER BY id",
                                (incident_id,))
        i["risk_score"] = risk_score(incident_id)
    return i


def set_status(incident_id, status, actor="admin"):
    return get(incident_id) if db.set_status("incidents", incident_id, status, STATUSES, actor) else None
