"""
Scanner safety: stops XSS Shield from being used to reach internal or private systems
(Server-Side Request Forgery, SSRF).

Every address the scanner fetches - the target and every redirect hop - must pass check():
  - scheme must be http or https (no file:, ftp:, data:, javascript: ...)
  - the host name is resolved, and EVERY address it resolves to must be public:
    loopback (127.x, ::1), private (10.x, 172.16-31.x, 192.168.x), link-local and cloud
    metadata (169.254.x, e.g. 169.254.169.254), carrier-grade NAT, multicast, reserved and
    unspecified addresses are refused
  - exception: SCAN_ALLOWLIST (the local test apps: Juice Shop on 3000, DVWA on 4280)

Limitation (stated honestly): the address is checked when the request is made; a DNS answer that
changes between the check and the connection (DNS rebinding) is reduced but not fully excluded.
For full protection run the scanner in a container or VM without access to the internal network.
"""
import ipaddress
import socket
from urllib.parse import urlsplit

import config


class UnsafeTarget(Exception):
    pass


def _host_port(url):
    p = urlsplit(url)
    port = p.port or (443 if p.scheme == "https" else 80)
    return p.scheme.lower(), (p.hostname or "").lower(), port


def origin(url, slash=False):
    """scheme://host[:port] in lower case (with a trailing / when slash=True, the form sites are stored in)."""
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}{'/' if slash else ''}".lower()


def check(url):
    """Return None if the URL is safe to fetch, otherwise raise UnsafeTarget with a plain reason."""
    scheme, host, port = _host_port(url)
    if scheme not in ("http", "https"):
        raise UnsafeTarget(f"Only http and https addresses can be scanned (got '{scheme or 'none'}').")
    if not host:
        raise UnsafeTarget("The address has no host name.")
    if f"{host}:{port}" in config.SCAN_ALLOWLIST:
        return
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise UnsafeTarget(f"The host name '{host}' could not be found.")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
                or ip.is_unspecified or ip in ipaddress.ip_network("100.64.0.0/10")):
            raise UnsafeTarget(f"'{host}' points to a private or internal address ({ip}); "
                               "scanning internal systems is blocked.")


def is_safe(url):
    try:
        check(url)
        return True
    except UnsafeTarget:
        return False


if __name__ == "__main__":
    for u in ["http://localhost:3000/", "http://localhost:5000/", "http://127.0.0.1/", "http://10.0.0.5/admin",
              "http://192.168.1.1/", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd", "http://[::1]/"]:
        print(("allowed " if is_safe(u) else "BLOCKED ") + u)
