"""Server-side sessions with rotating, single-use refresh tokens.

A session is a ``UserSession`` row. Its access token carries the row's id as
``sid`` and lives 15 minutes; the browser renews at ``/auth/refresh`` with an
opaque refresh token held in an HttpOnly cookie, which is replaced on every
renewal. Only a SHA-256 of the refresh token is stored.

Lifetimes, remembered session / ordinary one:

* idle: must be renewed every 30 days / every day, or it lapses;
* absolute: 90 days / 7 days from sign-in, however active.

Reuse detection, and the part most write-ups get wrong
------------------------------------------------------
Rotation gives you theft detection: if a token is presented after it has been
replaced, either the real browser or a thief is holding a stale copy, and the
server cannot tell which, so the safe move is to kill the session.

Implemented naively that logs people out constantly, because two perfectly
honest cases look exactly like theft:

* **Two tabs.** They share the cookie jar and each renews on its own schedule.
  The second one presents the value the first just replaced.
* **A lost response.** The browser sends a renewal, the server rotates, and the
  response never arrives — tab closed, network dropped, process killed. The
  browser still holds the old token and the server has already moved on. With
  strict rotation that session is unrecoverable: the user is signed out through
  no fault of their own.

Two mechanisms handle both without weakening theft detection:

1. ``REUSE_GRACE``: for a short window after a rotation, the token it replaced
   is still accepted. Outside the window, reuse revokes the session.
2. **Deterministic derivation.** The next refresh token is derived by HMAC from
   the one it replaces, keyed with the server secret. So a forgiven replay can
   be answered with *the same* token the first renewal issued, rather than
   rotating again. Without this, a replay inside the grace window would have to
   either rotate (invalidating the token the first response already delivered)
   or return nothing (leaving the caller with no way forward). The server stores
   only hashes and still recomputes the right answer, because the input is the
   hash it already has.
"""

import base64
import hashlib
import hmac
import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .config import settings
from .models import User, UserSession
from .portal_cookies import WEB_PORTALS
from .security import create_access_token

logger = logging.getLogger(__name__)

WEB_SESSION_PORTALS = frozenset(WEB_PORTALS)

IDLE_TIMEOUT_REMEMBERED = timedelta(days=30)
IDLE_TIMEOUT = timedelta(days=1)
ABSOLUTE_LIFETIME_REMEMBERED = timedelta(days=90)
ABSOLUTE_LIFETIME = timedelta(days=7)

#: How long a replaced refresh token is still forgiven. Long enough for a
#: second tab or a retry to catch up; short enough that a stolen token is
#: useful for seconds, not minutes.
REUSE_GRACE = timedelta(seconds=30)

#: A session-bound access token is worth little once copied: it lasts this long
#: and is then renewed. Keep it in minutes — this number is your exposure
#: window between a revocation and the token noticing.
ACCESS_TOKEN_LIFETIME = timedelta(minutes=15)


class SessionInvalid(Exception):
    """Anything that should send the browser back to sign-in."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime) -> datetime:
    """SQLite hands back naive datetimes; treat them as UTC."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def uses_server_session(portal: Optional[str]) -> bool:
    return portal in WEB_SESSION_PORTALS


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _token_from_bytes(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def next_refresh_token(session_id: str, presented_hash: str) -> str:
    """The refresh token that a renewal of ``presented_hash`` issues.

    Derived from the token it replaces, keyed with the server secret, so the
    server — which keeps only hashes — can recompute the answer it already gave
    without storing the token itself. See the module docstring.
    """
    mac = hmac.new(
        settings.secret_key.encode(),
        f"refresh:{session_id}:{presented_hash}".encode(),
        hashlib.sha256,
    )
    return _token_from_bytes(mac.digest())


@dataclass
class IssuedSession:
    session: UserSession
    access_token: str
    refresh_token: Optional[str]


class SessionService:
    def __init__(self, db: AsyncSession):
        self.db = db

    def _access_token(self, user: User, user_session: UserSession) -> str:
        return create_access_token(
            user_id=user.id,
            session_id=user_session.id,
            portal=user_session.portal,
            lifetime=ACCESS_TOKEN_LIFETIME,
        )

    async def start(
        self,
        user: User,
        portal: str,
        *,
        remember_me: bool = False,
        user_agent: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> IssuedSession:
        """Open a session for one browser on one portal."""
        now = _now()
        session_id = _token_from_bytes(secrets.token_bytes(32))
        refresh_token = _token_from_bytes(secrets.token_bytes(32))
        lifetime = ABSOLUTE_LIFETIME_REMEMBERED if remember_me else ABSOLUTE_LIFETIME

        user_session = UserSession(
            id=session_id,
            user_id=user.id,
            portal=portal,
            refresh_hash=hash_refresh_token(refresh_token),
            created_at=now,
            rotated_at=now,
            last_used_at=now,
            expires_at=now + lifetime,
            token_version=user.token_version,
            remember_me=remember_me,
            user_agent=(user_agent or "")[:256] or None,
            ip_address=ip_address,
        )
        self.db.add(user_session)
        await self.db.flush()
        return IssuedSession(user_session, self._access_token(user, user_session), refresh_token)

    async def rotate(self, refresh_token: str, portal: Optional[str]) -> IssuedSession:
        """Exchange a refresh token for a new access token and a new refresh token.

        Raises ``SessionInvalid`` for anything that should send the browser to
        sign in. A token presented after it was replaced, outside the grace
        window, revokes the session.
        """
        now = _now()
        presented = hash_refresh_token(refresh_token)
        user_session = await self._find_by_refresh_hash(presented)
        if user_session is None or user_session.revoked_at is not None:
            raise SessionInvalid()

        # Matched on previous_refresh_hash rather than the current one.
        reused = user_session.refresh_hash != presented
        if reused and now - _aware(user_session.rotated_at) > REUSE_GRACE:
            await self._revoke(user_session, now, "refresh_reuse")
            logger.warning(
                "Refresh token reuse: session %s of user %s revoked",
                user_session.id,
                user_session.user_id,
            )
            raise SessionInvalid()

        # The portal is checked here too: a refresh cookie belonging to one
        # portal must not renew another's session even if it somehow arrives
        # with the wrong X-Portal header.
        idle_timeout = IDLE_TIMEOUT_REMEMBERED if user_session.remember_me else IDLE_TIMEOUT
        if (
            user_session.portal != portal
            or _aware(user_session.expires_at) <= now
            or _aware(user_session.last_used_at) + idle_timeout <= now
        ):
            await self._revoke(user_session, now, "expired")
            raise SessionInvalid()

        user = await self.db.get(User, user_session.user_id)
        if user is None or not user.is_active or user.token_version != user_session.token_version:
            await self._revoke(user_session, now, "account_changed")
            raise SessionInvalid()

        user_session.last_used_at = now
        new_refresh_token: Optional[str] = next_refresh_token(user_session.id, presented)
        if not reused:
            user_session.previous_refresh_hash = presented
            user_session.refresh_hash = hash_refresh_token(new_refresh_token)
            user_session.rotated_at = now
        elif hash_refresh_token(new_refresh_token) != user_session.refresh_hash:
            # A forgiven replay whose successor was not derived from it (a token
            # minted before derivation existed). It cannot be recomputed, so no
            # refresh token is returned; the access token still is, and the
            # browser keeps the cookie it has.
            new_refresh_token = None
        self.db.add(user_session)
        await self.db.flush()
        return IssuedSession(user_session, self._access_token(user, user_session), new_refresh_token)

    async def revoke_by_refresh_token(self, refresh_token: str, reason: str) -> None:
        user_session = await self._find_by_refresh_hash(hash_refresh_token(refresh_token))
        if user_session is not None and user_session.revoked_at is None:
            await self._revoke(user_session, _now(), reason)

    async def revoke_all_for_user(self, user: User, reason: str) -> int:
        """End every session of an account. Bumping ``token_version`` is what
        makes already-issued access tokens stop working at their next renewal."""
        now = _now()
        rows = (
            await self.db.execute(
                select(UserSession).where(
                    UserSession.user_id == user.id, UserSession.revoked_at.is_(None)
                )
            )
        ).scalars().all()
        for row in rows:
            await self._revoke(row, now, reason)
        user.token_version += 1
        self.db.add(user)
        await self.db.flush()
        return len(rows)

    async def list_for_user(self, user: User) -> Sequence[UserSession]:
        return (
            await self.db.execute(
                select(UserSession)
                .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
                .order_by(UserSession.last_used_at.desc())
            )
        ).scalars().all()

    async def revoke_for_user(self, user: User, session_id: str) -> bool:
        """Sign out one of the caller's own devices.

        Scoped to ``user`` on purpose: without that check the endpoint signs
        out anybody whose session id you can guess.
        """
        target = await self.get_active(session_id)
        if target is None or target.user_id != user.id:
            return False
        await self._revoke(target, _now(), "revoked_by_user")
        return True

    async def get_active(self, session_id: str) -> Optional[UserSession]:
        user_session = await self.db.get(UserSession, session_id)
        if user_session is None or user_session.revoked_at is not None:
            return None
        if _aware(user_session.expires_at) <= _now():
            return None
        return user_session

    async def _find_by_refresh_hash(self, token_hash: str) -> Optional[UserSession]:
        return (
            await self.db.execute(
                select(UserSession).where(
                    (UserSession.refresh_hash == token_hash)
                    | (UserSession.previous_refresh_hash == token_hash)
                )
            )
        ).scalars().first()

    async def _revoke(self, user_session: UserSession, when: datetime, reason: str) -> None:
        user_session.revoked_at = when
        user_session.revoked_reason = reason
        self.db.add(user_session)
        await self.db.flush()
