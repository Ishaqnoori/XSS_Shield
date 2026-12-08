"""
Input validation for every URL the API accepts (before any network access).

  - text, at most 2,048 characters, no control characters
  - scheme http or https only
  - a host name must be present
  - no embedded credentials (http://user:pass@host/ is refused)
Network-level safety (private/internal addresses, redirects) is enforced by url_guard.py when the
address is actually fetched.
"""
import re
from urllib.parse import urlsplit

MAX_URL = 2048


class InvalidInput(ValueError):
    pass


def validate_url(value):
    if not isinstance(value, str) or not value.strip():
        raise InvalidInput("Enter a website address.")
    url = clean_text(value).strip()
    if len(url) > MAX_URL:
        raise InvalidInput(f"The address is too long (more than {MAX_URL} characters).")
    if re.search(r"[\x00-\x1f\x7f]", url):
        raise InvalidInput("The address contains control characters.")
    p = urlsplit(url)
    if p.scheme.lower() not in ("http", "https"):
        raise InvalidInput("Only http:// and https:// addresses can be scanned.")
    if not p.hostname:
        raise InvalidInput("The address has no host name.")
    if p.username or p.password:
        raise InvalidInput("Addresses with a user name or password in them are not accepted.")
    return url


def clean_text(value):
    """Text from a request made valid Unicode (JSON can carry lone surrogates such as \\ud800, which
    SQLite, pyarrow and UTF-8 files cannot store). Pairs become the real character, lone ones U+FFFD."""
    from decoder import valid_text
    return valid_text(value) if isinstance(value, str) else value
