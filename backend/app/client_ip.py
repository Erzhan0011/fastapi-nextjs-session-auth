"""Who a request really came from, when it reached you through your own proxy.

The problem
-----------
Browser calls go to ``/api/*`` on the portal's own origin so the session cookie
stays first-party. The portal relays them to the API. By the time the API sees
the request, the address at the end of ``X-Forwarded-For`` is *the portal's own
egress address* — one address for every user of that portal. Key a login rate
limit on it and the whole organisation shares one bucket: the first person to
fat-finger their password locks out everyone.

The fix is for the portal to pass the real address on. But a header anyone can
set is worth nothing, so it is signed.

The trust chain, most trusted first
-----------------------------------
1. ``X-Client-IP`` with a fresh HMAC in ``X-Client-IP-Signature``, keyed with
   ``PORTAL_PROXY_SECRET`` — added by the portal proxy, which strips any copy
   the client sent.
2. The edge's client-IP header, but only when the request also carries the
   shared ``X-Edge-Auth`` secret that only your CDN adds.
3. The ``X-Forwarded-For`` entry ``TRUSTED_PROXY_HOPS`` from the right — the one
   your own load balancer appended. Anything further left is caller-supplied.
4. The socket peer.

Every step degrades to the next on anything suspicious, so a misconfiguration
costs you precision, never correctness.
"""

import hashlib
import hmac
import ipaddress
import logging
import time
from typing import Optional

logger = logging.getLogger(__name__)

PORTAL_CLIENT_IP_HEADER = "x-client-ip"
PORTAL_CLIENT_IP_SIGNATURE_HEADER = "x-client-ip-signature"

#: Added by your CDN to every request it forwards, checked against
#: EDGE_AUTH_SECRET. The edge's own client-IP header is believed only next to it.
EDGE_AUTH_HEADER = "x-edge-auth"
EDGE_CLIENT_IP_HEADER = "x-edge-client-ip"

#: How far a signature's timestamp may sit from our clock, either way. The hop
#: from portal to API takes milliseconds; this only absorbs clock skew, and it
#: bounds how long a signature observed on that hop stays replayable.
SIGNATURE_MAX_SKEW_SECONDS = 60


def sign_client_ip(secret: str, ip: str, timestamp: int) -> str:
    """The signature header value a portal sends for ``ip`` at ``timestamp``.

    Format: ``t=<unix seconds>,v1=<hex HMAC-SHA256 over "<t>.<ip>">``.

    The timestamp is inside the signed payload, so it cannot be moved forward to
    refresh a captured signature. ``portal/src/clientIpHeaders.ts`` must stay
    byte-compatible with this; ``portal/verify-hmac.mjs`` checks that it is.
    """
    mac = hmac.new(secret.encode(), f"{timestamp}.{ip}".encode(), hashlib.sha256)
    return f"t={timestamp},v1={mac.hexdigest()}"


def _valid_ip(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def portal_client_ip(headers, secret: str, now: Optional[float] = None) -> Optional[str]:
    """The browser's address as vouched for by one of your own portals, or None.

    Returns None — and the caller falls back to the next source — for every one
    of: no secret configured, a missing or malformed signature, a stale
    timestamp, a signature over a different address, a value that is not an IP.
    """
    if not secret:
        return None

    claimed = headers.get(PORTAL_CLIENT_IP_HEADER)
    signature = headers.get(PORTAL_CLIENT_IP_SIGNATURE_HEADER)
    if not claimed or not signature:
        return None

    try:
        parts = dict(item.split("=", 1) for item in signature.split(","))
        timestamp = int(parts["t"])
        provided = parts["v1"]
    except (KeyError, ValueError):
        return None

    if abs((now if now is not None else time.time()) - timestamp) > SIGNATURE_MAX_SKEW_SECONDS:
        return None

    expected = sign_client_ip(secret, claimed, timestamp)
    if not hmac.compare_digest(expected, f"t={timestamp},v1={provided}"):
        return None

    return _valid_ip(claimed)


def edge_client_ip(headers, secret: str) -> Optional[str]:
    """The client's address as reported by your CDN, or None.

    The edge's client-IP header is just a header anyone can send, so it counts
    only when the request also carries the shared edge secret. Compared with
    ``compare_digest``: a plain ``==`` on a secret leaks its prefix by timing.
    """
    if not secret:
        return None
    provided = headers.get(EDGE_AUTH_HEADER)
    if not provided or not hmac.compare_digest(provided, secret):
        if provided:
            logger.warning(
                "Request carried %s that does not match the edge secret; ignoring %s.",
                EDGE_AUTH_HEADER,
                EDGE_CLIENT_IP_HEADER,
            )
        return None
    claimed = (headers.get(EDGE_CLIENT_IP_HEADER) or "").strip()
    return _valid_ip(claimed) if claimed else None


def forwarded_for_ip(forwarded_for: Optional[str], trusted_hops: int) -> Optional[str]:
    """The ``X-Forwarded-For`` entry your own infrastructure appended.

    Each proxy *appends* the address it received the request from, so with N
    trusted hops in front of you, the Nth entry from the right is the last one
    you control. Everything to its left is whatever the caller sent, which is
    why reading ``xff.split(",")[0]`` — the usual snippet — is a spoofable
    identity check.
    """
    if not forwarded_for or trusted_hops <= 0:
        return None
    hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
    if not hops:
        return None
    return _valid_ip(hops[max(0, len(hops) - trusted_hops)])


def client_ip(request, settings) -> Optional[str]:
    """The best available address for a request, by the trust chain above."""
    headers = request.headers
    return (
        portal_client_ip(headers, settings.portal_proxy_secret)
        or edge_client_ip(headers, settings.edge_auth_secret)
        or forwarded_for_ip(headers.get("x-forwarded-for"), settings.trusted_proxy_hops)
        or (request.client.host if request.client else None)
    )


def rate_limit_key(ip: Optional[str]) -> str:
    """The bucket an address is counted against.

    IPv6 is grouped by /64: a single customer is routinely handed that whole
    range, so per-address limiting of IPv6 traffic limits nothing at all.
    """
    if not ip:
        return "unknown"
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if parsed.version == 6:
        return str(ipaddress.ip_network(f"{parsed}/64", strict=False))
    return str(parsed)
