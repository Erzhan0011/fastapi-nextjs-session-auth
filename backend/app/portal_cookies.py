"""Per-portal session cookie names.

The problem this solves
-----------------------
Several apps on one origin (``app.example.com/admin``, ``app.example.com/teacher``)
cannot share one pair of cookie names. If they did:

* signing in to one portal would overwrite the other's session, and
* the browser would attach the teacher cookie to admin requests.

So each portal gets its own pair, ``<portal>_access_token`` and
``<portal>_refresh_token``, and the portal is read from the ``X-Portal`` header,
which each portal's proxy overwrites on every relayed call (see ``portal/``).

Why ``__Host-``, and why everything is ``Path=/``
--------------------------------------------------
On ``*.example.com`` any sibling subdomain can set a cookie for the parent
domain — "cookie tossing" — for instance to pin a victim onto an attacker's
session. Browsers refuse a ``__Host-`` cookie that is not ``Secure``, that
carries a ``Domain``, or whose ``Path`` is not ``/``; and a tossed cookie cannot
shadow one set with those attributes. The prefix closes the attack.

The price: a ``__Host-`` cookie *must* be ``Path=/``, so you give up scoping the
refresh cookie to ``/api/auth``. That trade is worth taking. Path scoping is a
weak control anyway — it is not a security boundary, just a smaller blast
radius — while cookie tossing is a real session-fixation primitive. What keeps
the portals apart is the per-portal names plus the pinned ``X-Portal`` header,
and the refresh token is single-use and rotated regardless.

Over plain HTTP (local development) the prefix is illegal, so the same names are
used unprefixed.
"""

from dataclasses import dataclass
from typing import Optional, Tuple

from .config import settings

#: Portals whose sessions live in browser cookies. Native apps are not among
#: them: they hold a bearer token instead and never present a cookie.
WEB_PORTALS: Tuple[str, ...] = ("admin", "teacher", "lms")

#: Every session cookie lives at the root path — see the module docstring.
COOKIE_PATH = "/"

_HOST_PREFIX = "__Host-"


@dataclass(frozen=True)
class PortalCookies:
    portal: str
    access_name: str
    refresh_name: str
    path: str = COOKIE_PATH


def _name(portal: str, kind: str, *, secure: bool) -> str:
    return f"{_HOST_PREFIX if secure else ''}{portal}_{kind}_token"


def cookies_for_portal(portal: Optional[str]) -> Optional[PortalCookies]:
    """The cookie names of a web portal, or None for any other value."""
    if portal not in WEB_PORTALS:
        return None
    secure = settings.use_secure_cookies
    return PortalCookies(
        portal=portal,
        access_name=_name(portal, "access", secure=secure),
        refresh_name=_name(portal, "refresh", secure=secure),
    )


def cookies_for_header(portal_header: Optional[str]) -> Optional[PortalCookies]:
    """The cookies of the portal named by an ``X-Portal`` header value.

    None when the header is missing or names no web portal. Such a request is
    not cookie-authenticated at all, and no other portal's cookie stands in for
    the missing one — that substitution is exactly the bug this module exists to
    prevent.
    """
    return cookies_for_portal((portal_header or "").lower() or None)


def all_cookie_names() -> Tuple[str, ...]:
    """Every session cookie name in use, prefixed and plain.

    A CSRF origin check needs this: it must fire for whichever name is actually
    present, including the other scheme's, so a cookie left over from a
    protocol switch stays protected.
    """
    names = []
    for portal in WEB_PORTALS:
        for secure in (True, False):
            names.append(_name(portal, "access", secure=secure))
            names.append(_name(portal, "refresh", secure=secure))
    return tuple(names)
