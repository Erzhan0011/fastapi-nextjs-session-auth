"""The endpoints: login, refresh, me, logout, logout-all, sessions."""

from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .client_ip import client_ip
from .config import settings
from .db import get_db
from .models import User
from .portal_cookies import PortalCookies, cookies_for_header
from .security import decode_access_token, verify_password
from .sessions import (
    ACCESS_TOKEN_LIFETIME,
    SessionInvalid,
    SessionService,
    uses_server_session,
)

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str
    remember_me: bool = False


class UserOut(BaseModel):
    id: int
    username: str


class SessionOut(BaseModel):
    id: str
    portal: str
    created_at: str
    last_used_at: str
    user_agent: Optional[str]
    ip_address: Optional[str]
    current: bool


def _require_portal(x_portal: Optional[str]) -> PortalCookies:
    """Every cookie-authenticated route starts here.

    A request that names no web portal is not cookie-authenticated, and no
    other portal's cookie is a substitute for the missing one.
    """
    cookies = cookies_for_header(x_portal)
    if cookies is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="X-Portal header must name a web portal",
        )
    return cookies


def _set_session_cookies(
    response: Response,
    cookies: PortalCookies,
    *,
    access_token: str,
    refresh_token: Optional[str],
) -> None:
    """``HttpOnly`` so script cannot read it, ``SameSite=Lax`` so it does not
    ride a cross-site POST, ``Secure``+``__Host-`` wherever there is HTTPS."""
    secure = settings.use_secure_cookies
    response.set_cookie(
        key=cookies.access_name,
        value=access_token,
        httponly=True,
        secure=secure,
        samesite="lax",
        path=cookies.path,
        max_age=int(ACCESS_TOKEN_LIFETIME.total_seconds()),
    )
    if refresh_token is not None:
        response.set_cookie(
            key=cookies.refresh_name,
            value=refresh_token,
            httponly=True,
            secure=secure,
            samesite="lax",
            path=cookies.path,
        )


def _clear_session_cookies(response: Response, cookies: PortalCookies) -> None:
    for name in (cookies.access_name, cookies.refresh_name):
        response.delete_cookie(key=name, path=cookies.path)


async def current_user(
    request: Request,
    db: AsyncSession = Depends(get_db),
    x_portal: Optional[str] = Header(default=None),
) -> User:
    """Resolve the caller from the cookie of the portal they named.

    The session row is checked on every request, not just at renewal: that is
    what makes "sign out this device" take effect immediately rather than at
    the end of the access token's life.
    """
    cookies = _require_portal(x_portal)
    token = request.cookies.get(cookies.access_name)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")

    payload = decode_access_token(token)
    if payload is None or payload.get("portal") != cookies.portal:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")

    sessions = SessionService(db)
    user_session = await sessions.get_active(payload.get("sid", ""))
    if user_session is None or user_session.portal != cookies.portal:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session ended")

    user = await db.get(User, int(payload["sub"]))
    if user is None or not user.is_active or user.token_version != user_session.token_version:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session ended")

    request.state.session_id = user_session.id
    return user


@router.post("/login")
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    x_portal: Optional[str] = Header(default=None),
):
    cookies = _require_portal(x_portal)

    user = (
        await db.execute(select(User).where(User.username == body.username))
    ).scalars().first()
    # Same refusal either way: a different message for an unknown username
    # turns the endpoint into a username oracle.
    if user is None or not user.is_active or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    issued = await SessionService(db).start(
        user,
        cookies.portal,
        remember_me=body.remember_me,
        user_agent=request.headers.get("user-agent"),
        ip_address=client_ip(request, settings),
    )
    _set_session_cookies(
        response,
        cookies,
        access_token=issued.access_token,
        refresh_token=issued.refresh_token,
    )
    return {"user": UserOut(id=user.id, username=user.username)}


@router.post("/refresh")
async def refresh(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    x_portal: Optional[str] = Header(default=None),
):
    cookies = _require_portal(x_portal)
    if not uses_server_session(cookies.portal):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Portal has no sessions")

    refresh_token = request.cookies.get(cookies.refresh_name)
    if not refresh_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="No refresh cookie")

    try:
        issued = await SessionService(db).rotate(refresh_token, cookies.portal)
    except SessionInvalid:
        _clear_session_cookies(response, cookies)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session ended")

    _set_session_cookies(
        response,
        cookies,
        access_token=issued.access_token,
        refresh_token=issued.refresh_token,
    )
    return {"ok": True}


@router.get("/me", response_model=UserOut)
async def me(user: User = Depends(current_user)):
    return UserOut(id=user.id, username=user.username)


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    x_portal: Optional[str] = Header(default=None),
):
    """Ends this portal's session only. The user's other portals stay open."""
    cookies = _require_portal(x_portal)
    refresh_token = request.cookies.get(cookies.refresh_name)
    if refresh_token:
        await SessionService(db).revoke_by_refresh_token(refresh_token, "logout")
    _clear_session_cookies(response, cookies)
    return {"ok": True}


@router.post("/logout-all")
async def logout_all(
    response: Response,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(current_user),
    x_portal: Optional[str] = Header(default=None),
):
    cookies = _require_portal(x_portal)
    ended = await SessionService(db).revoke_all_for_user(user, "logout_all")
    _clear_session_cookies(response, cookies)
    return {"ok": True, "ended": ended}


@router.get("/sessions", response_model=list[SessionOut])
async def list_sessions(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(current_user),
):
    current_id = getattr(request.state, "session_id", None)
    rows = await SessionService(db).list_for_user(user)
    return [
        SessionOut(
            id=row.id,
            portal=row.portal,
            created_at=row.created_at.isoformat(),
            last_used_at=row.last_used_at.isoformat(),
            user_agent=row.user_agent,
            ip_address=row.ip_address,
            current=row.id == current_id,
        )
        for row in rows
    ]


@router.delete("/sessions/{session_id}")
async def revoke_session(
    session_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(current_user),
):
    """Sign out one device, the caller's own.

    A 404 rather than a 403 for someone else's session: a 403 would confirm
    that the id exists.
    """
    if not await SessionService(db).revoke_for_user(user, session_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such session")
    return {"ok": True}
