"""
Download a web page safely (time limit, size limit, http/https only).

Self-test:  python fetcher.py https://example.com
"""
import sys
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests

from config import FETCH_MAX_BYTES, FETCH_TIMEOUT, MAX_REDIRECTS
from url_guard import UnsafeTarget, check as check_target

HEADERS = {"User-Agent": "Mozilla/5.0 (XSS-Shield scanner; academic project)"}


class FetchError(Exception):
    """Raised with a plain-language message the user can act on."""


class NotReachable(FetchError):
    """Nothing answered at this address: the name does not exist, or no server accepted the connection."""


def _get_guarded(url, **kw):
    """GET with SSRF protection: the target and every redirect hop must pass url_guard.check()."""
    chain = []                                   # every address visited, in order (redirect hops + final)
    for _ in range(MAX_REDIRECTS + 1):
        check_target(url)
        chain.append(url)
        r = requests.get(url, headers=HEADERS, allow_redirects=False, **kw)
        if r.is_redirect and r.headers.get("Location"):
            url = urljoin(url, r.headers["Location"]); r.close(); continue
        r.xss_chain = chain
        return r
    raise FetchError(f"Too many redirects (more than {MAX_REDIRECTS}).")


def _open(url):
    """One guarded GET; every problem becomes a FetchError with a plain message."""
    try:
        return _get_guarded(url, timeout=FETCH_TIMEOUT, stream=True)
    except UnsafeTarget as e:
        raise (NotReachable if "could not be found" in str(e) else FetchError)(str(e)) from e
    except requests.Timeout as e:
        raise FetchError("The website took too long to answer. Try again or check the address.") from e
    except requests.ConnectionError as e:
        raise NotReachable("Could not connect to this website. Check the address, and that the site is running.") from e
    except requests.RequestException as e:
        raise FetchError(f"Could not open the page ({e.__class__.__name__}).") from e


def with_www(url):
    """The same address on www.<host>, or None when that does not apply (already www, an IP address,
    localhost or a single-label name)."""
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    if not host or host.startswith("www.") or "." not in host or host.replace(".", "").isdigit() or ":" in host:
        return None
    return urlunsplit(p._replace(netloc="www." + p.netloc.lower()))


def _open_any(url):
    """Many sites only answer on www.<domain> (lists such as Tranco give the bare domain). When nothing
    answers at the address as given, the www. address is tried once - it passes the same SSRF guard. Any
    other problem (an error page, a timeout, a blocked address) is reported as it is."""
    try:
        return _open(url)
    except NotReachable as first:
        alt = with_www(url)
        if not alt:
            raise
        try:
            return _open(alt)
        except FetchError:
            raise first from None


def fetch_page(url):
    """Return {"final_url", "html", "headers" (lower-case keys), "set_cookies" (raw strings), "status"}.
    One normal GET request; raises FetchError on any problem."""
    if urlsplit(url).scheme not in ("http", "https"):
        raise FetchError("Only http:// and https:// addresses can be scanned.")
    r = _open_any(url)
    body = bytearray()
    try:
        for chunk in r.iter_content(65536):
            body += chunk
            if len(body) > FETCH_MAX_BYTES:
                break
    except requests.RequestException as e:      # the site dropped the connection while sending the page
        raise FetchError("The website stopped sending the page part-way. Try again later.") from e
    finally:
        r.close()
    if r.status_code >= 400:
        raise FetchError(f"The website answered with error {r.status_code}.")
    declared = "charset" in r.headers.get("Content-Type", "").lower()
    try:
        cookies = r.raw.headers.getlist("Set-Cookie")
    except AttributeError:
        cookies = [r.headers["Set-Cookie"]] if "Set-Cookie" in r.headers else []
    return {"final_url": r.url, "html": bytes(body).decode(r.encoding if declared else "utf-8", errors="replace"),
            "headers": {k.lower(): v for k, v in r.headers.items()}, "set_cookies": cookies, "status": r.status_code,
            "redirect_chain": getattr(r, "xss_chain", [r.url])}


def fetch_html(url):
    """Return (final_url, html_text). Raises FetchError on any problem."""
    p = fetch_page(url)
    return p["final_url"], p["html"]


def fetch_text(url, max_bytes=32_000):
    """Small helper for files like security.txt. Returns text or None (never raises)."""
    try:
        r = _get_guarded(url, timeout=8)
    except (requests.RequestException, UnsafeTarget, FetchError):
        return None
    if r.status_code != 200 or "html" in r.headers.get("Content-Type", "").lower():
        return None
    return r.text[:max_bytes]


if __name__ == "__main__":
    final, page = fetch_html(sys.argv[1] if len(sys.argv) > 1 else "https://example.com")
    print(final, "|", len(page), "characters")
