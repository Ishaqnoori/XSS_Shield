"""
Responsible disclosure for risks found by passive monitoring. Nothing is ever exploited, and
nothing is sent until a person approves it.

  ContactFinder      1. Contact: line in /.well-known/security.txt (RFC 9116)
                     2. government site (.gov.in / .nic.in) -> CERT-In
                     3. security@<domain> (common convention; if there is no reply, report to CERT-In)
  DisclosureManager  Found -> Reported -> Acknowledged -> Fixed
                     one open report per website; every monitoring run updates it, and it is
                     marked Fixed automatically when the next run no longer finds the issues.
                     "Approve" writes a ready-to-send e-mail to logs/outbox/ (it is not sent automatically).

Report content follows CERT-In's guidance: summary, technical description, how to confirm
without exploitation, impact and suggested fix.
"""
import json
import os
import threading
import uuid
from urllib.parse import urlparse

import database as db
from config import CERT_IN_CONTACT, GOV_SUFFIXES, OUTBOX_DIR
from passive_check import status_of

_lock = threading.Lock()
STATUSES = ("Found", "Reported", "Acknowledged", "Fixed")
FIX = {
    "HTTPS": "Serve the whole site over HTTPS and redirect HTTP to HTTPS.",
    "HSTS": "Add the header Strict-Transport-Security: max-age=31536000; includeSubDomains.",
    "Cookies": "Set Secure, HttpOnly and SameSite on every cookie, especially session cookies.",
    "Content Security Policy": "Add a Content-Security-Policy whose script-src uses nonces or hashes and does not allow 'unsafe-inline'.",
    "Subresource Integrity": "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" to every script loaded from another website.",
    "Mixed content": "Load every script and stylesheet over HTTPS.",
}


def _row(r):
    d = dict(r); d["issues"] = json.loads(d.pop("issues_json")); d["created"] = d.pop("created_at"); d["updated"] = d.pop("updated_at")
    return d


# ---------------- ContactFinder ----------------
def find_contact(url, security_txt):
    domain = urlparse(url).netloc.lower().split(":")[0]
    contacts = (security_txt or {}).get("contacts") or []
    if contacts:
        return {"contact": contacts[0], "via": "security.txt (RFC 9116)"}
    if domain.endswith(GOV_SUFFIXES):
        return {"contact": CERT_IN_CONTACT, "via": "government site"}
    bare = domain[4:] if domain.startswith("www.") else domain
    return {"contact": f"mailto:security@{bare}", "via": "security@ convention (unverified; report to CERT-In if no reply)",
            "fallback": CERT_IN_CONTACT}


# ---------------- issues worth reporting ----------------
def issues_of(result):
    """Two separate kinds, never mixed up:
       possible_xss     the page's own script reads attacker-controllable input and writes it to a
                        sink - a possible DOM-based XSS found by reading, not proven by running
       config_advisory  a missing protection (CSP, cookie flags, HTTPS) on a poorly graded site -
                        a weakness that makes XSS easier or more harmful, NOT an XSS vulnerability"""
    if result.get("error"):
        return []
    out = []
    for r in result.get("risky_scripts", []):
        out.append({"key": f"risky:{r['source']}->{r['sink']}", "category": "possible_xss", "severity": "High",
                    "title": "Possible DOM-based XSS in the page's own script (not proven)",
                    "evidence": f"Inline script #{r['script']} reads {r['source']} and writes it to {r['sink']}.",
                    "fix": "Do not write values from the URL into the page as HTML; use textContent, or sanitise first."})
    failed = {c["name"]: c for c in result["checks"] if status_of(c) == "FAIL"}
    if result["grade"] in ("D", "F"):
        for name in ("Content Security Policy", "Cookies", "HTTPS"):
            if name in failed:
                out.append({"key": f"check:{name}", "category": "config_advisory", "severity": "Medium",
                            "title": f"Configuration advisory: {name} protection missing", "evidence": failed[name]["detail"], "fix": FIX[name]})
    return out


def draft_text(d):
    lines = [f"Subject: Security issue found on {d['domain']} (responsible disclosure)", "",
             "Hello,", "",
             f"During passive monitoring of popular Indian websites, XSS Shield found the following weaknesses on {d['url']}.",
             "No attack was sent: the findings come only from a normal visit to the page and its public headers.", ""]
    sections = [("POSSIBLE XSS RISK (found by reading the page's code; please verify):", True),
                ("CONFIGURATION ADVISORIES (missing protections - these are not XSS vulnerabilities by themselves):", False)]
    for heading, is_xss in sections:
        items = [i for i in d["issues"] if (i.get("category") == "possible_xss") == is_xss]
        if items:
            lines += [heading, ""]
            for n, it in enumerate(items, 1):
                lines += [f"{n}. {it['title']}", f"   Evidence: {it['evidence']}", f"   Suggested fix: {it['fix']}", ""]
    lines += [f"Protection grade: {d['grade']} ({d['score']}/100).", "",
              "Impact: these weaknesses make Cross-Site Scripting attacks on your visitors easier or more harmful.",
              "How to confirm: check the response headers and the inline scripts of the page listed above.",
              "We will re-check the page after 24 hours and will not publish these details.", "",
              "Regards,", "XSS Shield (academic project, CMR College of Engineering & Technology)"]
    return "\n".join(lines)


# ---------------- DisclosureManager ----------------
def update_from_run(results):
    with _lock:
        for r in results:
            if r.get("error"):
                continue
            issues = issues_of(r)
            row = db.one("SELECT * FROM disclosures WHERE url=? AND status != 'Fixed' ORDER BY created_at DESC LIMIT 1", (r["site"],))
            d = _row(row) if row else None
            with db.tx() as c:
                if d and not issues:
                    c.execute("UPDATE disclosures SET status='Fixed', updated_at=? WHERE id=?", (db.now(), d["id"]))
                elif d:
                    d.update(issues=issues, grade=r["grade"], score=r["score"])
                    c.execute("UPDATE disclosures SET issues_json=?, grade=?, score=?, draft=?, updated_at=? WHERE id=?",
                              (json.dumps(issues), r["grade"], r["score"], draft_text(d), db.now(), d["id"]))
                elif issues:
                    d = {"id": uuid.uuid4().hex[:8], "url": r["site"], "domain": urlparse(r["site"]).netloc,
                         "issues": issues, "grade": r["grade"], "score": r["score"], **find_contact(r["site"], r.get("security_txt"))}
                    c.execute("INSERT INTO disclosures (id, site_id, url, domain, issues_json, grade, score, status, contact, via, "
                              "fallback, draft, created_at, updated_at) VALUES (?,?,?,?,?,?,?,'Found',?,?,?,?,?,?)",
                              (d["id"], db.site_id(r["site"], con=c), d["url"], d["domain"], json.dumps(issues), d["grade"], d["score"],
                               d["contact"], d["via"], d.get("fallback"), draft_text(d), db.now(), db.now()))
        return list_all()


def list_all():
    return [_row(r) for r in db.rows("SELECT * FROM disclosures ORDER BY created_at DESC")]


def approve(did, actor="admin"):
    """Mark as Reported and write the e-mail to the outbox for a person to send."""
    with _lock:
        row = db.one("SELECT * FROM disclosures WHERE id=?", (did,))
        if not row:
            return None
        d = _row(row)
        with db.tx() as c:
            c.execute("UPDATE disclosures SET status='Reported', updated_at=? WHERE id=?", (db.now(), did))
        os.makedirs(OUTBOX_DIR, exist_ok=True)
        with open(os.path.join(OUTBOX_DIR, f"{did}.txt"), "w", encoding="utf-8") as f:
            f.write(f"To: {d['contact']}\n{d['draft']}\n")
        db.audit(actor, "disclosure_approved", {"id": did, "url": d["url"]})
        return _row(db.one("SELECT * FROM disclosures WHERE id=?", (did,)))


def set_status(did, new, actor="admin"):
    if not db.set_status("disclosures", did, new, STATUSES, actor):
        return None
    row = db.one("SELECT * FROM disclosures WHERE id=?", (did,))
    return _row(row) if row else None
