"""
The scanner's decision for one downloaded page: which pieces of code are XSS.

Shared by the API (/scan) and the real-website evaluation (models/real_site_eval.py), so both judge
exactly the same way. Nothing is sent anywhere here: it works on the URL and the HTML already fetched.
"""
from urllib.parse import urlsplit, urlunsplit

from bs4 import BeautifulSoup

import model
import risk
from decoder import decode_info, try_decode
from segments import all_segments


def visit_url(url):
    """The address the scanner opens, and the parameters it leaves out. A parameter whose value
    contains HTML/JavaScript syntax (after decoding) is possible attack input, so it is never sent:
    the model still judges it from the address, but no attack ever reaches the website. The # part
    is never sent by browsers either."""
    p = urlsplit(url)
    kept, withheld = [], []
    for pair in filter(None, p.query.split("&")):
        name, _, value = pair.partition("=")
        (withheld if value and model.CODE_SYNTAX.search(try_decode(value)) else kept).append(pair)
    names = list(dict.fromkeys(try_decode(pair.partition("=")[0]) for pair in withheld))
    return urlunsplit((p.scheme, p.netloc, p.path or "/", "&".join(kept), "")), names


def analyse(url, html, soup=None):
    """Returns (pieces, scores): the segments of the URL and the page, and the verdict for each.
    The site's own scripts look like attacks to the model (they are short code too), so a piece of the
    PAGE only counts if it also does something attacks do; one that does not is safe whatever the model
    would say, so it is not sent to the model at all (on big pages this is most of the work). Input from
    the URL is attacker-controlled, so the model alone decides there."""
    pieces = all_segments(url, html, soup if soup is not None else BeautifulSoup(html, "html.parser"))
    scores, todo = [None] * len(pieces), []
    for i, p in enumerate(pieces):
        if p["origin"] == "page" and p["xss_type"] == "Stored":
            info = decode_info(p["text"])
            if not risk.has_attack_evidence(info["decoded"]):
                scores[i] = {"label": "safe", "probability": 0.0, "confidence": 1.0, "decoded": info["decoded"],
                             "encoded": info["encoded"], "note": "site's own code, no attack behaviour"}
                continue
        todo.append(i)
    for i, s in zip(todo, model.score([pieces[i]["text"] for i in todo]) if todo else []):
        scores[i] = s
    return pieces, scores
