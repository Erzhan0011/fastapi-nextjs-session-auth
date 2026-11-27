# Multi-portal session auth for FastAPI + Next.js

A reference implementation of cookie-based authentication for the case the
usual tutorials skip: **several Next.js apps on one origin, sharing one FastAPI
backend**, with HttpOnly cookies, rotating single-use refresh tokens, and a
rate limit that can actually tell your users apart.

Everything here is extracted from a production system serving several thousand
daily users across four portals. 48 tests, no framework magic, ~900 lines you
can read in one sitting.

```
backend/app/portal_cookies.py   which cookie belongs to which app
backend/app/sessions.py         rotation, theft detection, the grace window
backend/app/client_ip.py        who the request is really from
portal/src/middleware.ts        pinning the portal, signing the address
```

---

## The four problems this solves

### 1. Two apps on one origin overwrite each other's session

You serve `app.example.com/admin` and `app.example.com/teacher`. Both set a
cookie called `access_token`. Signing in to one silently destroys the other's
session, and the browser attaches the teacher's cookie to admin requests —
where, if the backend is at all trusting, it is simply accepted.

**Here:** each app gets its own cookie pair, `<portal>_access_token` and
`<portal>_refresh_token`. The backend reads *only* the pair named by the
`X-Portal` header, and a request naming no portal is not authenticated at all —
no other portal's cookie stands in for the missing one.

The header is pinned by each app's own middleware rather than sent by the
client, so a browser cannot ask the backend to read a different portal's cookie
out of the jar.

### 2. A sibling subdomain can plant your session cookie

On `*.example.com`, anything at `docs.example.com` — a forgotten static site, a
vendor's widget, an XSS on a subdomain nobody owns any more — can set a cookie
for the parent domain. That is **cookie tossing**, and it is a session-fixation
primitive: pin a victim onto an attacker-controlled session and read what they
do in it.

**Here:** every cookie carries the `__Host-` prefix over HTTPS. Browsers refuse
a `__Host-` cookie that is not `Secure`, that has a `Domain`, or whose `Path` is
not `/` — and a tossed cookie cannot shadow one set with those attributes.

The price is real and worth naming: a `__Host-` cookie **must** be `Path=/`, so
you give up scoping the refresh cookie to `/api/auth`. Path scoping was never a
security boundary anyway — any page on the origin can fetch any path — while
cookie tossing is an actual attack. See [`portal_cookies.py`](backend/app/portal_cookies.py).

### 3. Refresh token rotation logs honest users out

Rotation is the standard advice: each refresh token is single-use, and a token
presented twice means either the real browser or a thief is holding a stale
copy. The server cannot tell which, so it kills the session.

Implemented literally, this signs people out constantly, because **two
completely honest cases are indistinguishable from theft**:

- **Two tabs.** They share one cookie jar and each renews on its own schedule.
  The second presents the value the first just replaced.
- **A lost response.** The browser sends a renewal, the server rotates, and the
  response never arrives — tab closed, laptop slept, connection dropped. The
  browser still holds the old token; the server has moved on. That session is
  now unrecoverable through no fault of the user's.

**Here:** two mechanisms, neither of which weakens theft detection.

*A grace window.* For 30 seconds after a rotation, the token it replaced is
still accepted. Outside the window, reuse revokes the session.

*Deterministic derivation.* The next refresh token is derived by HMAC from the
one it replaces, keyed with the server secret:

```python
def next_refresh_token(session_id: str, presented_hash: str) -> str:
    mac = hmac.new(
        settings.secret_key.encode(),
        f"refresh:{session_id}:{presented_hash}".encode(),
        hashlib.sha256,
    )
    return base64.urlsafe_b64encode(mac.digest()).rstrip(b"=").decode()
```

This is the part worth stealing. A forgiven replay can be answered with *the
same token the first renewal issued*, because the server can recompute it from
the hash it already stores. Without derivation, a replay inside the window has
only bad options: rotate again (invalidating the token the first response
already delivered to the other tab) or return nothing (leaving that caller with
no way forward). The server never stores a refresh token — only its SHA-256 —
and still always knows the right answer.

```
tab A  ──refresh(T0)──>  rotate: T0 → T1, remember hash(T0)   ──> T1
tab B  ──refresh(T0)──>  inside grace: derive from T0 again   ──> T1   (same token)
thief  ──refresh(T0)──>  31s later: revoke the whole session  ──> 401
```

### 4. Your rate limit counts everyone as one person

To keep the cookie first-party, browser calls go to `/api/*` on the portal's own
origin and the portal relays them. So the backend sees **the portal server's
egress address** on every request. A login rate limit keyed on that is shared by
your entire userbase: one person fat-fingering a password locks out everybody.

The usual fix, `request.headers["x-forwarded-for"].split(",")[0]`, is worse than
no fix — that entry is whatever the *client* sent, so anyone can rotate through
fake addresses and bypass the limit entirely.

**Here:** a four-step trust chain, each step degrading to the next, so a
misconfiguration costs precision and never correctness:

| # | Source | Trusted because |
|---|---|---|
| 1 | `X-Client-IP` + `X-Client-IP-Signature` | HMAC-SHA256 from a secret only your portals hold, timestamp inside the signed payload, 60s freshness |
| 2 | the edge's client-IP header | only alongside a shared secret your CDN adds and strips |
| 3 | `X-Forwarded-For`, Nth entry **from the right** | each proxy *appends*; the Nth from the right is the last hop you control |
| 4 | the socket peer | nothing in front of you |

IPv6 is bucketed per `/64`, because a single customer routinely gets that whole
range and per-address limiting of IPv6 limits nothing at all.

The portal strips any client-supplied copy of these headers before relaying, so
a browser setting them gains nothing even if the secret leaks into a bundle
(it cannot: no `NEXT_PUBLIC_` prefix).

---

## Run it

```bash
git clone https://github.com/Erzhan0011/fastapi-nextjs-session-auth
cd fastapi-nextjs-session-auth/backend

python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

pytest                                   # 48 tests
uvicorn app.main:app --reload --port 8000
```

It seeds `demo` / `demo-password` into a local SQLite file on first boot.

```bash
# sign in to the admin portal
curl -i -X POST localhost:8000/api/auth/login \
  -H 'X-Portal: admin' -H 'Origin: http://localhost:3000' \
  -H 'Content-Type: application/json' \
  -d '{"username":"demo","password":"demo-password"}' -c jar.txt

# the cookie works for admin...
curl -s localhost:8000/api/auth/me -H 'X-Portal: admin' -b jar.txt

# ...and is invisible to the teacher portal, from the same jar
curl -s localhost:8000/api/auth/me -H 'X-Portal: teacher' -b jar.txt
```

The two HMAC implementations — Python's `hmac` and the portal's WebCrypto — must
agree byte for byte, and a mismatch **fails open** (the backend ignores the
header and everyone shares a bucket again). So it is checked:

```bash
cd portal && node verify-hmac.mjs
```

### Wiring up a portal

Copy [`portal/src/`](portal/src/) into your Next.js app, set the env vars, done.

```bash
PORTAL_PROXY_SECRET=$(openssl rand -hex 32)   # same value in the backend
TRUSTED_PROXY_HOPS=1                          # how many proxies you run
NEXT_PUBLIC_PORTAL=admin                      # which portal this deployment is
```

```ts
// next.config.ts — keep the cookie first-party
async rewrites() {
  return [{ source: "/api/:path*", destination: `${process.env.API_URL}/api/:path*` }];
}
```

---

## What the tests cover

`pytest` in `backend/`, 48 tests, no mocks of the thing under test:

- **[`test_portal_cookies.py`](backend/tests/test_portal_cookies.py)** — portals never share a name; `__Host-` only over HTTPS; `Path=/` always; an unknown portal gets nothing.
- **[`test_sessions.py`](backend/tests/test_sessions.py)** — rotation; reuse revokes; a second tab does not; a lost response recovers; a portal's token cannot renew another's; idle and absolute expiry; `token_version` retires every session; you can only revoke your own.
- **[`test_client_ip.py`](backend/tests/test_client_ip.py)** — unsigned headers ignored; wrong key rejected; a signature does not transfer to another address; a captured signature cannot be replayed under a fresh timestamp; XFF counted from the right; IPv6 per `/64`.
- **[`test_api.py`](backend/tests/test_api.py)** — real HTTP: cookies are `HttpOnly`; an admin cookie is invisible to a teacher request from the same jar; login refuses unknown users and wrong passwords *identically*, so it is not a username oracle; a cross-origin cookie write is blocked.

---

## Design notes

**Access tokens are 15 minutes and carry a `sid`.** A stateless JWT cannot be
withdrawn before it expires, which makes "sign out this device" a lie. Here the
token names a session row that is checked on every request, so revocation is
immediate. The short lifetime bounds the damage if that check is ever skipped.

**Only a SHA-256 of each refresh token is stored.** A database leak does not
hand out live sessions.

**`token_version` on the user.** Bump it and every existing session is retired
at once — a password change, a lockout, a forced sign-out — without a query per
request or a revocation list to sweep.

**Logout ends one portal.** Signing out of admin leaves teacher alone, because
they are separate sessions. `/auth/logout-all` ends everything, and
`/auth/sessions` lists devices so a user can end one.

**The CSRF origin check only fires when a session cookie is present.** A
bearer-token client has no cookie to be ridden, so there is nothing to forge.
`SameSite=Lax` already blocks the cross-site POST; this catches what Lax does
not, notably a same-site subdomain.

## What is deliberately not here

A reference implementation earns trust by being small, so this is not a
framework and does not try to be your auth system:

- **No user management** — registration, password reset, email verification.
- **No OAuth, OIDC or MFA.** They compose with this; they are not this.
- **No distributed rate limiter.** The in-memory one is per process. Across
  several, move the counter to Redis.
- **No migrations.** `create_all` on boot is fine for a reference; your project
  has Alembic.
- **No full Next.js demo app.** The portal side is three files, and a demo app
  would be ninety.

## Licence

MIT. Take the parts you need.
