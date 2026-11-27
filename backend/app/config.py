"""Settings. Every value here has a safe local default and an env override."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    #: JWT signing key. Generate with `openssl rand -hex 32`.
    secret_key: str = "dev-only-insecure-key-change-me-0123456789abcdef"
    algorithm: str = "HS256"

    database_url: str = "sqlite+aiosqlite:///./sessions.db"

    #: HTTPS in front? Controls `Secure` and the `__Host-` cookie prefix.
    #: Must be False for plain-HTTP local development, True everywhere else.
    use_secure_cookies: bool = False

    #: Shared with every portal proxy. Empty disables signed client addresses,
    #: and the backend falls back to X-Forwarded-For.
    portal_proxy_secret: str = ""

    #: Secret your CDN/edge adds to requests it forwards. Empty disables
    #: trusting the edge's client-IP header.
    edge_auth_secret: str = ""

    #: How many X-Forwarded-For entries from the right your own infrastructure
    #: appended. 0 means the header is not evidence of anything (local dev).
    trusted_proxy_hops: int = 0


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
