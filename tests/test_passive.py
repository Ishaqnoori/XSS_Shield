"""
Checks for passive mode and the Attacker Watch.

Run:  python tests/test_passive.py
It starts a stub website on a free local port. HTTPS cases are tested with prepared responses,
because the local stub can only serve plain HTTP.
"""
import os
import shutil
import tempfile

from support import StubSite, case, finish, log_line

import config                          # noqa: E402
TMP = tempfile.mkdtemp()
config.DB_FILE = os.path.join(TMP, "test.db"); config.OUTBOX_DIR = os.path.join(TMP, "outbox")
config.SALT_FILE = os.path.join(TMP, "salt.key")
import database                        # noqa: E402
database.DB_FILE = config.DB_FILE
import attacker_watch                  # noqa: E402
import disclosure                      # noqa: E402
import monitor                         # noqa: E402
import passive_check as pc             # noqa: E402
disclosure.OUTBOX_DIR = config.OUTBOX_DIR
attacker_watch.SALT_FILE = config.SALT_FILE

GOOD_HTML = ('<html><head></head><body><script nonce="n1">var a=1;</script>'
             '<script src="https://cdn.other.com/x.js" integrity="sha384-abc" crossorigin="anonymous"></script></body></html>')
GOOD = {"final_url": "https://good.example.in/", "html": GOOD_HTML, "status": 200,
        "headers": {"strict-transport-security": "max-age=31536000", "content-security-policy": "script-src 'nonce-n1' https://cdn.other.com"},
        "set_cookies": ["sid=1; Path=/; Secure; HttpOnly; SameSite=Lax"]}


def variant(**changes):
    p = {k: (dict(v) if isinstance(v, dict) else v) for k, v in GOOD.items()}
    for k, v in changes.items():
        if k in ("headers",):
            p["headers"].update(v)
        else:
            p[k] = v
    return p


def main():
    with StubSite() as site:
        checks(site.url)
    shutil.rmtree(TMP, ignore_errors=True)
    finish()


def checks(base):
    # ---------- passive protection check (prepared HTTPS responses) ----------
    r = pc.check(GOOD, "Contact: mailto:sec@good.example.in")
    case("Fully protected HTTPS page gets grade A (100)", r["grade"] == "A" and r["score"] == 100, r["score"])
    r = pc.check(variant(headers={"content-security-policy": "script-src 'self' 'unsafe-inline'"}))
    case("CSP with 'unsafe-inline' fails the CSP check", not r["checks"][3]["passed"], r["checks"][3])
    r = pc.check(variant(headers={"content-security-policy": "default-src 'self'; script-src 'none'"}))
    case("CSP script-src 'none' (no script may run) passes the CSP check", r["checks"][3]["passed"], r["checks"][3])
    r = pc.check(variant(headers={"content-security-policy": "script-src 'none' 'unsafe-inline'"}))
    case("...but 'none' mixed with other sources does not count as 'none'", not r["checks"][3]["passed"])
    r = pc.check(variant(set_cookies=["sid=1; Secure; SameSite=Lax"]))
    case("Cookie without HttpOnly fails the cookie check", not r["checks"][2]["passed"] and "HttpOnly" in r["checks"][2]["detail"])
    r = pc.check(variant(headers={"strict-transport-security": "max-age=600"}))
    case("Short HSTS max-age fails", not r["checks"][1]["passed"])
    r = pc.check(variant(html='<script src="http://cdn.other.com/a.js"></script>'))
    case("HTTP script on HTTPS page fails mixed content", not r["checks"][5]["passed"])
    r = pc.check(variant(html='<script src="https://cdn.other.com/a.js"></script>'))
    case("External script without integrity fails SRI", not r["checks"][4]["passed"])
    risky = ('<script>document.getElementById("x").innerHTML = location.hash.slice(1);</script>'
             '<script src="https://cdn.other.com/x.js" integrity="sha384-abc"></script>')
    r = pc.check(variant(html=risky, headers={"content-security-policy": ""}))      # 75/100 = B before the cap
    case("Risky source->sink script with no CSP caps the grade at C", r["grade"] == "C" and r["capped"] and r["risky_scripts"], r["grade"])
    case("Safe script is not reported as risky", not pc.find_risky_scripts(pc.BeautifulSoup('<script>document.title="x"</script>', "html.parser")))
    case("Missing security.txt is noted", any("security.txt" in n for n in pc.check(GOOD, None)["notes"]))

    # ---------- live passive check over HTTP ----------
    r = pc.check_url(f"{base}/weak")
    case("Weak page: F, risky script found, security.txt found", r["grade"] == "F" and r["risky_scripts"] and r["security_txt"]["found"], r["grade"])
    r = pc.check_url(f"{base}/secure")
    case("Protected page: cookie, CSP and SRI checks pass", all(c["passed"] for c in r["checks"] if c["name"] in ("Cookies", "Content Security Policy", "Subresource Integrity")))

    # ---------- change tracker ----------
    before, after = pc.check(GOOD), pc.check(variant(headers={"content-security-policy": ""}))
    ch = monitor.compare(before, after)
    case("Change tracker reports a removed CSP and the grade drop", any("Content Security Policy" in c for c in ch) and any("Grade dropped" in c for c in ch), ch)
    case("Change tracker reports nothing when nothing changed", monitor.compare(before, pc.check(GOOD)) == [])
    case("Indian domain filter", monitor.is_indian("sbi.co.in") and monitor.is_indian("india.gov.in") and not monitor.is_indian("google.com"))

    # ---------- contact finder + disclosure lifecycle ----------
    c = disclosure.find_contact("https://x.example.in/", {"contacts": ["mailto:psirt@x.example.in"]})
    case("Contact from security.txt is used first", c["contact"] == "mailto:psirt@x.example.in")
    case("Government site goes to CERT-In", "CERT-In" in disclosure.find_contact("https://dept.gov.in/", None)["contact"])
    case("Other site falls back to security@", disclosure.find_contact("https://www.shop.co.in/", None)["contact"] == "mailto:security@shop.co.in")
    weak = pc.check_url(f"{base}/weak") | {"site": f"{base}/weak"}
    items = disclosure.update_from_run([weak])
    d = items[0]
    case("A risky site gets a draft report with status Found", d["status"] == "Found" and "No attack was sent" in d["draft"])
    cats = {i["category"] for i in d["issues"]}
    case("Possible XSS and configuration advisories are kept separate", cats == {"possible_xss", "config_advisory"}
         and "not XSS vulnerabilities by themselves" in d["draft"], cats)
    d = disclosure.approve(d["id"])
    case("Approving writes the e-mail to the outbox and marks Reported",
         d["status"] == "Reported" and os.path.exists(os.path.join(config.OUTBOX_DIR, d["id"] + ".txt")))
    fixed = pc.check(GOOD) | {"site": f"{base}/weak"}
    items = disclosure.update_from_run([fixed])
    case("When the next run finds no issues, the report is marked Fixed", items[0]["status"] == "Fixed", items[0]["status"])

    # ---------- attacker watch (prepared log) ----------
    log = []
    for i in range(25):
        log.append(f'10.0.0.9 - - [02/Nov/2026:10:00:{i:02d} +0000] "GET /page{i} HTTP/1.1" 404 10 "-" "XSStrike/3.1"')
    for i, v in enumerate(["test", "%3Cb%3E", "%27%22%3E%3C", "<i>x</i>"]):
        log.append(f'10.0.0.9 - - [02/Nov/2026:10:01:{i:02d} +0000] "GET /?q={v.replace(" ", "%20")} HTTP/1.1" 200 10 "-" "XSStrike/3.1"')
    log.append('10.0.0.9 - - [02/Nov/2026:10:02:00 +0000] "GET /?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E HTTP/1.1" 200 10 "-" "XSStrike/3.1"')
    for i, q in enumerate(["phone", "phone case", "charger"]):
        log.append(f'10.0.0.5 - - [02/Nov/2026:10:0{i}:30 +0000] "GET /?q={q.replace(" ", "%20")} HTTP/1.1" 200 10 "-" "Mozilla/5.0 Chrome/130"')
    w = attacker_watch.Watch()
    for line in log:
        w.observe(attacker_watch.parse_line(line))
    s = w.summary()
    att = next(v for v in s["visitors"] if v["user_agent"].startswith("XSStrike"))
    stages = [t["stage"] for t in att["timeline"]]
    case("Attacker moves Scouting -> Testing -> Attacking, in that order", stages == ["Scouting", "Testing", "Attacking"], stages)
    case("Warning comes before the attack (Testing alert precedes Attacking)",
         [a["stage"] for a in s["alerts"]].index("Testing") < [a["stage"] for a in s["alerts"]].index("Attacking"))
    case("Likely attack point is identified", att["likely_target"] == "/?q=", att["likely_target"])
    normal = next(v for v in s["visitors"] if v["user_agent"].startswith("Mozilla"))
    case("Normal visitor stays Normal", normal["stage"] == "Normal", normal["stage"])
    case("Visitors are shown as hashes, never as IP addresses", all("10.0.0" not in str(v) for v in s["visitors"]))
    case("No cookies set -> cookie check is NOT_APPLICABLE, not a pass or fail",
         pc.check(variant(set_cookies=[]))["checks"][2]["status"] == "NOT_APPLICABLE")
    common = attacker_watch.parse_line(log_line("/?q=<b>").rsplit(' "-" ', 1)[0])     # "common" format: no referrer / UA
    case("Access logs in the 'common' format (no browser field) are read too", common and common["ua"] == "" and common["params"], common)

    # ---------- the sample logs used to show the project (samples/) ----------
    samples = os.path.join(os.path.dirname(__file__), "..", "samples")
    normal = attacker_watch.analyze_file(os.path.join(samples, "normal_access.log")).summary()["visitors"]
    case("Sample normal log: all 15 visitors stay Normal, none flagged as unusual", len(normal) == 15 and
         all(v["stage"] == "Normal" and not (v["anomaly"] or {}).get("anomalous") for v in normal), [v["stage"] for v in normal])
    test = attacker_watch.analyze_file(os.path.join(samples, "attack_access.log")).summary()["visitors"]
    paths = sorted(tuple(t["stage"] for t in v["timeline"]) for v in test)
    case("Sample test log: scanner Scouting, quiet attacker Scouting -> Testing -> Attacking, the rest Normal",
         paths == [()] * 6 + [("Scouting",), ("Scouting", "Testing", "Attacking")], paths)


if __name__ == "__main__":
    main()
