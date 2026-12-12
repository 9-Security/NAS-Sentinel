"""
HTTP request guard for the NAS Sentinel local web server.

Defends the loopback-bound UI/API against:
  * DNS rebinding  - an attacker-controlled hostname re-resolved to 127.0.0.1
    makes the browser treat the attacker page as same-origin with this server.
    Rejecting unexpected Host headers breaks that attack, because the browser
    still sends the attacker's hostname in Host.
  * Cross-origin requests - any request carrying an Origin that differs from
    the Host it was sent to, and browser-flagged cross-site /api/* fetches.

All functions are pure (no I/O, no globals) so they can be unit-tested.
Non-browser clients (curl, scripts) usually send neither Origin nor
Sec-Fetch-Site; they pass the guard and are still subject to Bearer auth.
"""
import ipaddress
import urllib.parse
from typing import Iterable, Mapping, NamedTuple, Optional, Tuple

# Hostnames that always resolve to this machine without DNS.
LOOPBACK_HOSTNAMES = frozenset({"localhost", "localhost.localdomain"})

# Sec-Fetch-Site values a browser may send for requests we accept on /api/*.
# "none" = user typed the URL / opened a bookmark (no initiating site).
API_ALLOWED_FETCH_SITES = frozenset({"same-origin", "none"})

# Applied to every response (static files, JSON, errors).
# Scripts: same-origin files only. No inline <script>, no on* attributes, no
# javascript: URLs and no eval - UI events are wired through the data-action
# registry in app.js. 'unsafe-inline' remains for styles only (inline style
# attributes are not a script-execution vector).
CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "script-src-attr 'none'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])

SECURITY_HEADERS: Tuple[Tuple[str, str], ...] = (
    ("Content-Security-Policy", CONTENT_SECURITY_POLICY),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
)


class GuardResult(NamedTuple):
    ok: bool
    status: int = 200
    code: str = ""
    reason: str = ""


ALLOWED = GuardResult(True)


def _normalize_hostname(name: str) -> str:
    name = (name or "").strip().lower()
    if name.startswith("[") and name.endswith("]"):
        name = name[1:-1]
    return name.rstrip(".")


def parse_host_header(value: Optional[str]) -> Optional[Tuple[str, Optional[int]]]:
    """Parse a Host header into (hostname, port). Returns None if malformed."""
    value = (value or "").strip()
    if not value or any(c in value for c in "/?#@ \t\\"):
        return None
    try:
        parts = urllib.parse.urlsplit("//" + value)
        hostname = parts.hostname  # lowercased, IPv6 brackets stripped
        port = parts.port  # raises ValueError if invalid
    except ValueError:
        return None
    if not hostname:
        return None
    return _normalize_hostname(hostname), port


def parse_allowed_hosts(raw: Optional[str]) -> frozenset:
    """Parse a comma-separated allowlist (e.g. MONITOR_ALLOWED_HOSTS)."""
    if not raw:
        return frozenset()
    if isinstance(raw, (list, tuple, set, frozenset)):
        items: Iterable[str] = raw
    else:
        items = str(raw).split(",")
    return frozenset(n for n in (_normalize_hostname(i) for i in items) if n)


def is_allowed_hostname(hostname: str, extra_allowed: Iterable[str] = ()) -> bool:
    """
    IP literals and loopback names are always allowed: DNS rebinding needs an
    attacker-controlled *name*, and a browser never sends an IP literal Host
    for a page loaded from a domain. Other names must be explicitly allowlisted.
    """
    name = _normalize_hostname(hostname)
    if not name:
        return False
    if name in LOOPBACK_HOSTNAMES:
        return True
    try:
        ipaddress.ip_address(name.split("%", 1)[0])
        return True
    except ValueError:
        pass
    return name in {_normalize_hostname(h) for h in extra_allowed}


def is_same_origin(origin: str, host_header: str) -> bool:
    """True if the Origin header's authority matches the Host header exactly."""
    origin = (origin or "").strip()
    if not origin or origin.lower() == "null":
        return False
    try:
        parts = urllib.parse.urlsplit(origin)
        scheme = parts.scheme.lower()
        o_host = parts.hostname
        o_port = parts.port
    except ValueError:
        return False
    if scheme not in ("http", "https") or not o_host:
        return False
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username:
        return False
    parsed_host = parse_host_header(host_header)
    if parsed_host is None:
        return False
    h_name, h_port = parsed_host
    default_port = 443 if scheme == "https" else 80
    return (
        _normalize_hostname(o_host) == h_name
        and (o_port or default_port) == (h_port or default_port)
    )


def check_request(
    path: str,
    headers: Mapping[str, str],
    extra_allowed_hosts: Iterable[str] = (),
) -> GuardResult:
    """
    Decide whether a request may proceed.

    1. Host must be present, well-formed and allowed (DNS rebinding defense).
    2. If Origin is present it must equal the Host authority (cross-origin defense).
    3. For /api/*, a browser-supplied Sec-Fetch-Site must be same-origin or none.
       Top-level navigations to static pages stay allowed so links still work.
    """
    host_header = headers.get("Host")
    parsed_host = parse_host_header(host_header)
    if parsed_host is None:
        return GuardResult(False, 400, "bad_host", "Missing or malformed Host header.")
    if not is_allowed_hostname(parsed_host[0], extra_allowed_hosts):
        return GuardResult(
            False, 403, "host_not_allowed",
            "Host not allowed. Open the UI via http://127.0.0.1:<port>, or add this "
            "hostname to MONITOR_ALLOWED_HOSTS if you intentionally use a custom name.",
        )

    origin = headers.get("Origin")
    if origin is not None and not is_same_origin(origin, host_header):
        return GuardResult(False, 403, "cross_origin", "Cross-origin request refused.")

    if (path or "").startswith("/api/"):
        fetch_site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
        if fetch_site and fetch_site not in API_ALLOWED_FETCH_SITES:
            return GuardResult(False, 403, "cross_site_fetch", "Cross-site API request refused.")

    return ALLOWED
