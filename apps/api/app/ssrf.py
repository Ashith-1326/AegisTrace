"""SSRF guard for webhook URLs and any outbound fetch target.

Policy: https only (http allowed for localhost in development), no credentials
in URL, hostname must not be localhost/*.local/metadata names, and every IP the
hostname resolves to must be globally routable. DNS failure at configuration
time is tolerated (webhook may be provisioned later; some resolvers also
wildcard-answer) but IP literals are always checked at config time. Any code
that fetches a webhook URL MUST call validate_url(resolve=True) immediately
before the fetch and
on every redirect hop via validate_redirect_chain().
"""
from __future__ import annotations
import ipaddress, re, socket
from urllib.parse import urlparse
from .config import settings
from .errors import ApiError

_BLOCKED_HOSTS = {"localhost", "metadata.google.internal", "metadata", "instance-data"}

def _ip_blocked(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return not addr.is_global  # private, loopback, link-local, reserved, multicast, unspecified

def resolve_host(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})

def validate_url(url: str, *, resolve: bool = True) -> str:
    url = (url or "").strip()
    if not url:
        return url
    if len(url) > 500:
        raise ApiError(422, "Webhook URL too long", "ssrf_blocked")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    try:
        _port = parsed.port
    except ValueError:
        raise ApiError(422, "Webhook URL port is invalid", "ssrf_blocked")
    # Decimal/octal/hex IP encodings (2130706433, 0177.0.0.1, 0x7f000001)
    # resolve to loopback in libc but are not ipaddress literals.
    if re.fullmatch(r"(0[xX][0-9a-fA-F]+|\d+)(\.(0[xX][0-9a-fA-F]+|\d+)){0,3}", host) and \
            not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        raise ApiError(422, "Webhook URL IP encoding is not allowed", "ssrf_blocked")
    if re.fullmatch(r"0\d+(\.\d+){3}", host):  # leading-zero octal dotted form
        raise ApiError(422, "Webhook URL IP encoding is not allowed", "ssrf_blocked")
    dev_local = (settings.environment != "production" and parsed.scheme == "http"
                 and host in ("localhost", "127.0.0.1", "::1"))
    if parsed.scheme not in ("https", "http") or (parsed.scheme == "http" and not dev_local):
        raise ApiError(422, "Webhook URL must use https", "ssrf_blocked")
    if not host or parsed.username or parsed.password:
        raise ApiError(422, "Webhook URL must have a host and no embedded credentials", "ssrf_blocked")
    if host in _BLOCKED_HOSTS or host.endswith(".local") or host.endswith(".internal"):
        if not dev_local:
            raise ApiError(422, "Webhook URL host is not allowed", "ssrf_blocked")
        return url
    try:
        ipaddress.ip_address(host)
        is_literal = True
    except ValueError:
        is_literal = False
    if is_literal:
        if _ip_blocked(host) and not dev_local:
            raise ApiError(422, "Webhook URL IP is not publicly routable", "ssrf_blocked")
        return url
    if resolve:
        try:
            ips = resolve_host(host)
        except (socket.gaierror, UnicodeError):
            return url  # unresolved at config time; re-checked before fetch
        if any(_ip_blocked(ip) for ip in ips):
            raise ApiError(422, "Webhook URL resolves to a non-public IP", "ssrf_blocked")
    return url

def validate_redirect_chain(urls: list[str]) -> None:
    """Call before following redirects: every hop must pass the same guard."""
    for u in urls:
        validate_url(u, resolve=True)
