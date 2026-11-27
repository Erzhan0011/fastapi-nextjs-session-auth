"""The two tables the pattern needs."""

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(128))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    #: Bumped to retire every existing session of this account at once — a
    #: password change, a lockout, a forced sign-out. Each session records the
    #: version it was opened under, and a mismatch kills it at the next renewal
    #: without a query per request.
    token_version: Mapped[int] = mapped_column(Integer, default=0)


class UserSession(Base):
    """One signed-in browser, for one portal.

    Only a SHA-256 of the refresh token is stored, so a database leak does not
    hand out live sessions.
    """

    __tablename__ = "user_sessions"

    id: Mapped[str] = mapped_column(String(43), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    portal: Mapped[str] = mapped_column(String(32))

    refresh_hash: Mapped[str] = mapped_column(String(64), index=True)
    #: The hash this one replaced, kept so a renewal that arrives twice inside
    #: the grace window is recognised as a catch-up rather than a theft.
    previous_refresh_hash: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    rotated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)

    token_version: Mapped[int] = mapped_column(Integer, default=0)
    remember_me: Mapped[bool] = mapped_column(Boolean, default=False)

    #: Shown on the "your devices" screen so a user can recognise a session.
    user_agent: Mapped[str | None] = mapped_column(String(256), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
