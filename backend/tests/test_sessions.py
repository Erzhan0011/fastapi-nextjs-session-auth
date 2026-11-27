"""Rotation, theft detection, and the two honest cases that look like theft."""

from datetime import timedelta

import pytest

from app import sessions as sessions_module
from app.sessions import (
    REUSE_GRACE,
    SessionInvalid,
    SessionService,
    hash_refresh_token,
)


async def test_login_issues_a_session(db, user):
    issued = await SessionService(db).start(user, "admin")
    assert issued.access_token and issued.refresh_token
    assert issued.session.portal == "admin"


async def test_only_the_hash_is_stored(db, user):
    issued = await SessionService(db).start(user, "admin")
    # A database leak must not hand out live sessions.
    assert issued.session.refresh_hash == hash_refresh_token(issued.refresh_token)
    assert issued.refresh_token not in issued.session.refresh_hash


async def test_rotation_replaces_the_token(db, user):
    service = SessionService(db)
    first = await service.start(user, "admin")
    second = await service.rotate(first.refresh_token, "admin")
    assert second.refresh_token != first.refresh_token
    assert second.session.id == first.session.id


async def test_reuse_outside_the_grace_window_kills_the_session(db, user, monkeypatch):
    service = SessionService(db)
    first = await service.start(user, "admin")
    await service.rotate(first.refresh_token, "admin")

    # Age the rotation past the grace window.
    first.session.rotated_at = first.session.rotated_at - REUSE_GRACE - timedelta(seconds=1)
    await db.flush()

    with pytest.raises(SessionInvalid):
        await service.rotate(first.refresh_token, "admin")

    await db.refresh(first.session)
    assert first.session.revoked_at is not None
    assert first.session.revoked_reason == "refresh_reuse"


async def test_a_revoked_session_cannot_be_renewed(db, user):
    service = SessionService(db)
    first = await service.start(user, "admin")
    second = await service.rotate(first.refresh_token, "admin")
    first.session.rotated_at = first.session.rotated_at - REUSE_GRACE - timedelta(seconds=1)
    await db.flush()
    with pytest.raises(SessionInvalid):
        await service.rotate(first.refresh_token, "admin")
    # The live token dies with the session, which is the point of detection.
    with pytest.raises(SessionInvalid):
        await service.rotate(second.refresh_token, "admin")


async def test_second_tab_inside_the_grace_window_is_forgiven(db, user):
    """Two tabs share the cookie jar; the slower one presents the replaced
    token. It must get a working session, not a sign-out."""
    service = SessionService(db)
    first = await service.start(user, "admin")
    tab_one = await service.rotate(first.refresh_token, "admin")

    tab_two = await service.rotate(first.refresh_token, "admin")

    assert tab_two.access_token
    assert tab_two.session.revoked_at is None
    # It is handed the *same* token the first renewal issued, so both tabs end
    # up holding a cookie that still works.
    assert tab_two.refresh_token == tab_one.refresh_token


async def test_a_lost_response_can_be_recovered(db, user):
    """The server rotated but the browser never got the answer. Retrying with
    the old token inside the window returns the same new one."""
    service = SessionService(db)
    first = await service.start(user, "admin")
    lost = await service.rotate(first.refresh_token, "admin")

    retry = await service.rotate(first.refresh_token, "admin")

    assert retry.refresh_token == lost.refresh_token
    # And the recovered token genuinely works afterwards.
    assert await service.rotate(retry.refresh_token, "admin")


async def test_forgiving_a_replay_does_not_rotate_again(db, user):
    service = SessionService(db)
    first = await service.start(user, "admin")
    await service.rotate(first.refresh_token, "admin")
    before = first.session.refresh_hash
    await service.rotate(first.refresh_token, "admin")
    assert first.session.refresh_hash == before


async def test_a_token_cannot_renew_another_portals_session(db, user):
    service = SessionService(db)
    issued = await service.start(user, "admin")
    with pytest.raises(SessionInvalid):
        await service.rotate(issued.refresh_token, "teacher")


async def test_portals_hold_independent_sessions(db, user):
    service = SessionService(db)
    admin = await service.start(user, "admin")
    teacher = await service.start(user, "teacher")
    assert admin.session.id != teacher.session.id

    await service.revoke_by_refresh_token(admin.refresh_token, "logout")

    # Signing out of one portal must not sign the user out of the other.
    assert await service.rotate(teacher.refresh_token, "teacher")


async def test_expired_session_is_refused(db, user):
    service = SessionService(db)
    issued = await service.start(user, "admin")
    issued.session.expires_at = issued.session.expires_at - timedelta(days=400)
    await db.flush()
    with pytest.raises(SessionInvalid):
        await service.rotate(issued.refresh_token, "admin")


async def test_idle_session_lapses(db, user):
    service = SessionService(db)
    issued = await service.start(user, "admin")
    issued.session.last_used_at = issued.session.last_used_at - timedelta(days=2)
    await db.flush()
    with pytest.raises(SessionInvalid):
        await service.rotate(issued.refresh_token, "admin")


async def test_remembered_session_survives_the_same_idle_gap(db, user):
    service = SessionService(db)
    issued = await service.start(user, "admin", remember_me=True)
    issued.session.last_used_at = issued.session.last_used_at - timedelta(days=2)
    await db.flush()
    assert await service.rotate(issued.refresh_token, "admin")


async def test_logout_all_ends_every_session(db, user):
    service = SessionService(db)
    admin = await service.start(user, "admin")
    teacher = await service.start(user, "teacher")

    ended = await service.revoke_all_for_user(user, "logout_all")

    assert ended == 2
    for issued in (admin, teacher):
        with pytest.raises(SessionInvalid):
            await service.rotate(issued.refresh_token, issued.session.portal)


async def test_a_deactivated_account_cannot_renew(db, user):
    service = SessionService(db)
    issued = await service.start(user, "admin")
    user.is_active = False
    await db.flush()
    with pytest.raises(SessionInvalid):
        await service.rotate(issued.refresh_token, "admin")


async def test_token_version_bump_retires_old_sessions(db, user):
    service = SessionService(db)
    issued = await service.start(user, "admin")
    user.token_version += 1  # e.g. a password change
    await db.flush()
    with pytest.raises(SessionInvalid):
        await service.rotate(issued.refresh_token, "admin")


async def test_a_user_can_only_revoke_their_own_sessions(db, user):
    from app.models import User
    from app.security import hash_password

    other = User(username="other", password_hash=hash_password("x"))
    db.add(other)
    await db.flush()

    service = SessionService(db)
    victim = await service.start(other, "admin")

    assert await service.revoke_for_user(user, victim.session.id) is False
    assert victim.session.revoked_at is None


async def test_unknown_token_is_refused(db, user):
    with pytest.raises(SessionInvalid):
        await SessionService(db).rotate("not-a-real-token", "admin")
