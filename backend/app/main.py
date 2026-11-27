"""App wiring: CSRF origin check, a login rate limit, and the auth routes.

Run it:  uvicorn app.main:app --reload --port 8000
"""

import logging
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .client_ip import client_ip, rate_limit_key
from .config import settings
from .csrf import is_allowed
from .db import Base, SessionLocal, engine
from .models import User
from .portal_cookies import all_cookie_names
from .routes import router
from .security import hash_password

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

#: Origins allowed to make cookie-authenticated writes — your portals.
ALLOWED_ORIGINS = (
    "http://localhost:3000",
    "http://localhost:3001",
    "http://localhost:3002",
)

LOGIN_LIMIT = 10
LOGIN_WINDOW_SECONDS = 60
_login_hits: dict[str, deque] = defaultdict(deque)


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    # A demo account, so the repo is runnable in one command.
    async with SessionLocal() as db:
        from sqlalchemy import select

        exists = (await db.execute(select(User).where(User.username == "demo"))).scalars().first()
        if exists is None:
            db.add(User(username="demo", password_hash=hash_password("demo-password")))
            await db.commit()
            logger.info("Seeded demo user: demo / demo-password")
    yield


app = FastAPI(title="Portal session auth", lifespan=lifespan)


@app.middleware("http")
async def csrf_origin_check(request: Request, call_next):
    if not is_allowed(
        request.method,
        request.headers,
        request.cookies,
        cookie_names=all_cookie_names(),
        allowed_origins=ALLOWED_ORIGINS,
    ):
        return JSONResponse({"detail": "Origin not allowed"}, status_code=403)
    return await call_next(request)


@app.middleware("http")
async def login_rate_limit(request: Request, call_next):
    """Counted against the *browser's* address, which is the whole point of the
    signed ``X-Client-IP``: keyed on the portal's egress address instead, this
    limit would be shared by every user of that portal.

    In-memory, so it is per process — fine for one instance, and a demo. Across
    several, move the counter to Redis or your database.
    """
    if request.url.path.endswith("/auth/login") and request.method == "POST":
        key = rate_limit_key(client_ip(request, settings))
        now = time.monotonic()
        hits = _login_hits[key]
        while hits and now - hits[0] > LOGIN_WINDOW_SECONDS:
            hits.popleft()
        if len(hits) >= LOGIN_LIMIT:
            return JSONResponse({"detail": "Too many attempts"}, status_code=429)
        hits.append(now)
    return await call_next(request)


app.include_router(router, prefix="/api")


@app.get("/api/health")
async def health():
    return {"status": "ok"}
