"""
Passive Protection Check: grades how well a website is protected, WITHOUT sending any attack.

It only looks at what one normal visit returns (the page, its headers and cookies) plus the
public file /.well-known/security.txt. The six checks are the prevention measures described by
Stallings for passive attacks: encryption (HTTPS, HSTS), hash functions (CSP hashes, SRI) and
protection of authentication data (cookie flags).

  Check                    Pass condition                                                 Points
  HTTPS                    final URL uses https://                                          25
  HSTS                     Strict-Transport-Security with max-age >= 6 months               10
  Cookies                  every cookie has Secure, HttpOnly and SameSite                   20
  Content Security Policy  script-src (or default-src) uses nonces/hashes, no unsafe-inline 25
  Subresource Integrity    every external script has an integrity hash                      10
  Mixed content            HTTPS page loads no http:// scripts or styles                    10

Every check has one of three results:
  PASS            the control was observed and meets the criteria
  FAIL            the control is missing or insufficient
  NOT_APPLICABLE  the check does not apply to this page (no cookies set, no external scripts,
                  page not served over HTTPS for HSTS and mixed content)
Score = points earned / points of the checks that apply x 100.
Grade: A 90-100, B 75-89, C 60-74, D 40-59, F below 40.
If risky source-to-sink code is found and the CSP check failed, the grade is capped at C.

This is a security POSTURE grade (how well the site is protected), not an XSS finding:
a missing control is a weakness in protection, not proof that the site is vulnerable.

Self-test:  python passive_check.py https://example.com
"""
import re
import sys
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

POINTS = {"HTTPS": 25, "HSTS": 10, "Cookies": 20, "Content Security Policy": 25, "Subresource Integrity": 10, "Mixed content": 10}
SIX_MONTHS = 15_552_000
SOURCES = re.compile(r"location\s*\.\s*(hash|search|href)|document\s*\.\s*(url|documenturi|referrer|baseuri)|window\s*\.\s*name", re.I)
SINKS = re.compile(r"\.\s*(inner|outer)html\s*=|insertadjacenthtml\s*\(|document\s*\.\s*write(ln)?\s*\(|\beval\s*\(|"
                   r"set(timeout|interval)\s*\(\s*[^,()]*\+|new\s+function\s*\(|\.src\s*=|location\s*(\.href)?\s*=(?!=)", re.I)


def grade_of(score):
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"


PASS, FAIL, NA = "PASS", "FAIL", "NOT_APPLICABLE"


def _check_https(final_url):
    ok = urlparse(final_url).scheme == "https"
    return (PASS, "Page is served over HTTPS (encrypted).") if ok else (FAIL, "Page is served over plain HTTP: anyone on the network can read or change it.")


def _check_hsts(headers, https):
    v = headers.get("strict-transport-security", "")
    m = re.search(r"max-age\s*=\s*(\d+)", v, re.I)
    age = int(m.group(1)) if m else 0
    if not https:
        return NA, "Not applicable: HSTS only works over HTTPS, and this page is not HTTPS."
    if not v:
        return FAIL, "No Strict-Transport-Security header: the site can be downgraded to HTTP."
    if age < SIX_MONTHS:
        return FAIL, f"HSTS max-age is {age} seconds, less than 6 months."
    return PASS, f"HSTS is on (max-age {age} seconds)."


def _check_cookies(set_cookies):
    if not set_cookies:
        return NA, "Not applicable: no cookies are set on this page.", []
    weak = []
    for c in set_cookies:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        missing = [f for f, rx in (("Secure", r";\s*secure"), ("HttpOnly", r";\s*httponly"), ("SameSite", r";\s*samesite\s*="))
                   if not re.search(rx, low)]
        if missing:
            weak.append({"cookie": name, "missing": missing})
    if weak:
        names = ", ".join(f"{w['cookie']} (no {'/'.join(w['missing'])})" for w in weak)
        return FAIL, f"Weak cookies: {names}. Without HttpOnly, an XSS attack can read them.", weak
    return PASS, f"All {len(set_cookies)} cookie(s) have Secure, HttpOnly and SameSite.", []


def _csp_value(headers, soup):
    v = headers.get("content-security-policy", "")
    if not v:
        meta = soup.find("meta", attrs={"http-equiv": re.compile("content-security-policy", re.I)})
        v = meta.get("content", "") if meta else ""
    return v


def _check_csp(csp):
    if not csp:
        return FAIL, "No Content Security Policy: injected scripts are allowed to run."
    dirs = {d.strip().split(" ")[0].lower(): d.strip() for d in csp.split(";") if d.strip()}
    script = dirs.get("script-src") or dirs.get("default-src")
    if not script:
        return FAIL, "CSP has no script-src or default-src, so it does not limit scripts."
    s = script.lower()
    if s.split()[1:] == ["'none'"]:
        return PASS, "CSP blocks all scripts ('none'): injected scripts cannot run."
    if "'unsafe-inline'" in s and "'strict-dynamic'" not in s and not re.search(r"'(nonce|sha256|sha384|sha512)-", s):
        return FAIL, "CSP allows 'unsafe-inline', so injected inline scripts still run."
    if re.search(r"'(nonce|sha256|sha384|sha512)-", s):
        return PASS, "CSP allows only scripts with a matching nonce or hash: injected scripts are blocked."
    return FAIL, "CSP exists but uses no nonces or hashes, so it gives weak protection against XSS."


def _external_scripts(soup, final_url):
    host = urlparse(final_url).netloc.lower()
    out = []
    for tag in soup.find_all("script", src=True):
        full = urljoin(final_url, tag["src"])
        if urlparse(full).netloc.lower() not in ("", host):
            out.append((full, tag.get("integrity")))
    return out


def _check_sri(soup, final_url):
    ext = _external_scripts(soup, final_url)
    missing = [u for u, integ in ext if not integ]
    if not ext:
        return NA, "Not applicable: no scripts are loaded from other websites.", []
    if missing:
        return FAIL, f"{len(missing)} of {len(ext)} external script(s) have no integrity hash.", missing[:10]
    return PASS, f"All {len(ext)} external script(s) have an integrity hash.", []


def _check_mixed(soup, final_url, https):
    if not https:
        return NA, "Not applicable: the whole page is HTTP.", []
    bad = [t.get("src") or t.get("href") for t in soup.find_all(["script", "link", "iframe"])
           if (t.name != "link" or "stylesheet" in " ".join(t.get("rel") or []).lower())
           and str(t.get("src") or t.get("href") or "").lower().startswith("http://")]
    if bad:
        return FAIL, f"{len(bad)} script(s)/style(s) loaded over plain HTTP on an HTTPS page.", bad[:10]
    return PASS, "No scripts or styles are loaded over plain HTTP.", []


def find_risky_scripts(soup):
    """The page's OWN inline scripts that read attacker-controllable input (source) and write it
    somewhere it can run (sink) - the pattern behind DOM-based XSS. Found by reading, not running."""
    found = []
    for i, tag in enumerate(soup.find_all("script")):
        if tag.get("src"):
            continue
        code = tag.string or tag.get_text() or ""
        src, snk = SOURCES.search(code), SINKS.search(code)
        if src and snk:
            found.append({"script": i + 1, "source": src.group(0), "sink": snk.group(0).strip(), "code": code.strip()[:200]})
    return found


def parse_security_txt(text):
    if not text:
        return {"found": False, "contacts": []}
    contacts = [m.group(1).strip() for m in re.finditer(r"^\s*contact\s*:\s*(.+)$", text, re.I | re.M)]
    return {"found": True, "contacts": contacts}


def check(page, security_txt=None, soup=None):
    """page = fetcher.fetch_page() result. security_txt = text of /.well-known/security.txt or None.
    soup = the page already parsed by the scanner (it is only read here), so it is not parsed twice."""
    final_url, headers = page["final_url"], page["headers"]
    soup = soup or BeautifulSoup(page["html"], "html.parser")
    https_ok, https_msg = _check_https(final_url)
    https = https_ok == PASS
    hsts_ok, hsts_msg = _check_hsts(headers, https)
    ck_ok, ck_msg, weak_cookies = _check_cookies(page.get("set_cookies") or [])
    csp_ok, csp_msg = _check_csp(_csp_value(headers, soup))
    sri_ok, sri_msg, no_sri = _check_sri(soup, final_url)
    mix_ok, mix_msg, mixed = _check_mixed(soup, final_url, https)
    checks = [("HTTPS", https_ok, https_msg, None), ("HSTS", hsts_ok, hsts_msg, None),
              ("Cookies", ck_ok, ck_msg, weak_cookies), ("Content Security Policy", csp_ok, csp_msg, None),
              ("Subresource Integrity", sri_ok, sri_msg, no_sri), ("Mixed content", mix_ok, mix_msg, mixed)]
    applicable = sum(POINTS[n] for n, st, _, _ in checks if st != NA)
    earned = sum(POINTS[n] for n, st, _, _ in checks if st == PASS)
    score = round(100 * earned / applicable) if applicable else 0
    grade = grade_of(score)
    risky = find_risky_scripts(soup)
    capped = False
    if risky and csp_ok != PASS and grade in ("A", "B"):
        grade, capped = "C", True
    sec = parse_security_txt(security_txt)
    return {"url": final_url, "score": score, "grade": grade, "capped": capped,
            "kind": "security_posture", "points_applicable": applicable, "points_earned": earned,
            "checks": [{"name": n, "status": st, "passed": st == PASS, "points": POINTS[n] if st == PASS else 0,
                        "max": POINTS[n] if st != NA else 0, "detail": msg, **({"items": items} if items else {})}
                       for n, st, msg, items in checks],
            "risky_scripts": risky, "security_txt": sec,
            "notes": ([] if sec["found"] else ["No /.well-known/security.txt (RFC 9116): there is no published way to report security problems."])}


def status_of(c):
    """PASS / FAIL / NOT_APPLICABLE of one check (results stored by older versions only have "passed")."""
    return c.get("status", PASS if c["passed"] else FAIL)


def fetch_security_txt(url):
    """Text of /.well-known/security.txt on the site of `url`, or None."""
    from fetcher import fetch_text
    from url_guard import origin
    return fetch_text(origin(url) + "/.well-known/security.txt")


def check_url(url):
    """Fetch and check one URL: one normal visit plus security.txt. Raises fetcher.FetchError."""
    from fetcher import fetch_page
    page = fetch_page(url)
    return check(page, fetch_security_txt(page["final_url"]))


if __name__ == "__main__":
    r = check_url(sys.argv[1] if len(sys.argv) > 1 else "https://example.com")
    print(f"{r['url']}  grade {r['grade']} ({r['score']}/100){'  (capped: risky script, no CSP)' if r['capped'] else ''}")
    for c in r["checks"]:
        print(f"  {c['status']:14} {c['name']:24} {c['points']:>2}/{c['max']}  {c['detail']}")
    for s in r["risky_scripts"]:
        print(f"  RISKY script #{s['script']}: {s['source']} -> {s['sink']}")
    for n in r["notes"]:
        print("  NOTE ", n)
