"""Origin check for cookie-authenticated writes.

``SameSite=Lax`` already blocks the cross-site POST, so this is the second
layer: it catches the cases Lax does not, notably a same-site subdomain and
anything that arrives with a cookie but no plausible origin.

Checked only when a session cookie is actually present. A bearer-token client
(a native app) has no cookie to be ridden, so there is nothing to forge.
"""

from typing import Iterable, Optional
from urllib.parse import urlparse

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})


def origin_of(headers) -> Optional[str]:
    origin = headers.get("origin")
    if origin and origin != "null":
        return origin
    referer = headers.get("referer")
    if referer:
        parsed = urlparse(referer)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
    return None


def is_allowed(
    method: str,
    headers,
    cookies,
    *,
    cookie_names: Iterable[str],
    allowed_origins: Iterable[str],
) -> bool:
    if method.upper() in SAFE_METHODS:
        return True
    if not any(name in cookies for name in cookie_names):
        return True  # not cookie-authenticated; nothing to forge
    origin = origin_of(headers)
    if origin is None:
        # A cookie-authenticated write with no origin at all is not a browser
        # doing something ordinary. Refuse rather than guess.
        return False
    return origin in set(allowed_origins)
