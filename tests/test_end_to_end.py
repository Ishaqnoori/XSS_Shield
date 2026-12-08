"""
End-to-end check of the scanner: each case goes through the real /scan API over real HTTP, and the
website's own request log proves that no attack or test input was ever sent to it.

Run:  python tests/test_end_to_end.py      (starts a stub website on a free local port)
"""
from support import StubSite, case, finish

import app as api                                       # noqa: E402

CASES = [  # (name, path, expect_attack, expect_type, min_level)
    ("Plain search",                   "/?q=shoes",                                    False, None, None),
    ("Normal page, own scripts",       "/normal",                                      False, None, None),
    ("Reflected attack link",          "/?q=<script>alert(1)</script>",                True, "Reflected", "High"),
    ("Reflected, URL-encoded",         "/?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E", True, "Reflected", "High"),
    ("Reflected, double-encoded",      "/?q=%253Csvg%2520onload%253Dalert(1)%253E",    True, "Reflected", "Medium"),
    ("Stored attack in the page",      "/stored",                                      True, "Stored", "High"),
    ("DOM-based (# part read by the page's script)", "/dom#<img src=x onerror=alert(1)>", True, "DOM-based", "High"),
]
ORDER = ["Safe", "Low", "Medium", "High", "Critical"]


def main():
    client = api.app.test_client()
    with StubSite() as site:
        for name, path, want_attack, want_type, min_level in CASES:
            r = client.post("/scan", json={"url": site.url + path})
            data = r.get_json()
            if r.status_code != 200:
                case(name, False, f"HTTP {r.status_code}: {data}"); continue
            attacks = [f for f in data["findings"] if f["label"] == "malicious"]
            types, level = {f["xss_type"] for f in attacks}, data["risk"]["level"]
            problems = ([f"expected attack={want_attack}, got {len(attacks)} finding(s)"] if bool(attacks) != want_attack else []) \
                + ([f"expected type {want_type}, got {sorted(types)}"] if want_type and want_type not in types else []) \
                + ([f"expected at least {min_level}, got {level}"] if min_level and ORDER.index(level) < ORDER.index(min_level) else [])
            case(f"{name:46} {level:8} {data['risk']['score']:>3}/100", not problems, "; ".join(problems))
        r = client.post("/scan", json={"url": site.url + "/?q=<script>alert(1)</script>&lang=en"}).get_json()
        case("A parameter with code is left out of the visit; ordinary ones are kept",
             r["not_sent"] == ["q"] and r["visited"].endswith("/?lang=en"), {k: r[k] for k in ("visited", "not_sent")})
        case("The website received ordinary visits only: no attack, no test input", not site.got_attack() and
             any("q=shoes" in x for x in site.received), site.got_attack())
    # no internet / site down: an attack link is still judged from the address; a clean one reports the error
    r = client.post("/scan", json={"url": "https://no-such-site.invalid/search?q=<script>alert(document.cookie)</script>"})
    d = r.get_json()
    case("Site cannot be opened: the attack in the link is still found (page marked as not opened)",
         r.status_code == 200 and d["page_error"] and any(f["label"] == "malicious" and f["in_page"] is None for f in d["findings"]), d)
    r = client.post("/scan", json={"url": "https://no-such-site.invalid/search?q=shoes"})
    case("Site cannot be opened and the link is clean: the error is reported", r.status_code == 422, r.get_json())
    finish()


if __name__ == "__main__":
    main()
