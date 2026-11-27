"""End-to-end over HTTP: the cookies a browser would actually be sent."""

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db import Base, get_db
from app.main import app
from app.models import User
from app.security import hash_password


@pytest_asyncio.fixture
async def client():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with maker() as setup:
        setup.add(User(username="demo", password_hash=hash_password("demo-password")))
        await setup.commit()

    async def override_get_db():
        async with maker() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    # lifespan is skipped on purpose: the fixture owns the schema and the user.
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://localhost:8000"
    ) as c:
        yield c
    app.dependency_overrides.clear()
    await engine.dispose()


def portal(name):
    return {"X-Portal": name, "Origin": "http://localhost:3000"}


CREDS = {"username": "demo", "password": "demo-password"}


async def test_login_sets_only_that_portals_cookies(client):
    r = await client.post("/api/auth/login", json=CREDS, headers=portal("admin"))
    assert r.status_code == 200
    assert "admin_access_token" in client.cookies
    assert "admin_refresh_token" in client.cookies
    assert "teacher_access_token" not in client.cookies


async def test_cookies_are_httponly(client):
    r = await client.post("/api/auth/login", json=CREDS, headers=portal("admin"))
    # Script must not be able to read the session, so XSS cannot exfiltrate it.
    assert all("HttpOnly" in value for value in r.headers.get_list("set-cookie"))


async def test_me_requires_the_matching_portal_header(client):
    await client.post("/api/auth/login", json=CREDS, headers=portal("admin"))
    assert (await client.get("/api/auth/me", headers=portal("admin"))).status_code == 200
    # The admin cookie is in the jar, but a teacher request must not find it.
    assert (await client.get("/api/auth/me", headers=portal("teacher"))).status_code == 401


async def test_missing_portal_header_is_rejected(client):
    assert (await client.get("/api/auth/me")).status_code == 400


async def test_refresh_swaps_the_cookie(client):
    await client.post("/api/auth/login", json=CREDS, headers=portal("admin"))
    before = client.cookies["admin_refresh_token"]
    r = await client.post("/api/auth/refresh", headers=portal("admin"))
    assert r.status_code == 200
    assert client.cookies["admin_refresh_token"] != before
    assert (await client.get("/api/auth/me", headers=portal("admin"))).status_code == 200


async def test_logout_ends_the_session(client):
    await client.post("/api/auth/login", json=CREDS, headers=portal("admin"))
    assert (await client.post("/api/auth/logout", headers=portal("admin"))).status_code == 200
    assert (await client.get("/api/auth/me", headers=portal("admin"))).status_code == 401


async def test_wrong_password_is_refused(client):
    r = await client.post(
        "/api/auth/login",
        json={"username": "demo", "password": "wrong"},
        headers=portal("admin"),
    )
    assert r.status_code == 401


async def test_unknown_user_gives_the_same_refusal(client):
    """A different message or status for an unknown username turns login into
    a username oracle."""
    unknown = await client.post(
        "/api/auth/login",
        json={"username": "nobody", "password": "wrong"},
        headers=portal("admin"),
    )
    wrong_password = await client.post(
        "/api/auth/login",
        json={"username": "demo", "password": "wrong"},
        headers=portal("admin"),
    )
    assert unknown.status_code == wrong_password.status_code
    assert unknown.json() == wrong_password.json()


async def test_cookie_write_from_a_foreign_origin_is_blocked(client):
    await client.post("/api/auth/login", json=CREDS, headers=portal("admin"))
    r = await client.post(
        "/api/auth/logout",
        headers={"X-Portal": "admin", "Origin": "https://evil.example"},
    )
    assert r.status_code == 403


async def test_sessions_list_marks_the_current_one(client):
    await client.post("/api/auth/login", json=CREDS, headers=portal("admin"))
    rows = (await client.get("/api/auth/sessions", headers=portal("admin"))).json()
    assert len(rows) == 1
    assert rows[0]["current"] is True
