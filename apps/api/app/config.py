"""Environment-driven settings. Secrets come only from the environment."""
from __future__ import annotations
import logging, os
from functools import lru_cache
log = logging.getLogger("aegistrace.config")


def normalize_database_url(url: str) -> str:
    # Neon/Supabase URLs carry libpq params asyncpg rejects; strip them and
    # pass ssl via connect args instead (see Settings.db_connect_args).
    if "sslmode=" in url or "channel_binding=" in url:
        from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
        parts = urlsplit(url)
        q = [(k, v) for k, v in parse_qsl(parts.query)
             if k not in ("sslmode", "channel_binding")]
        url = urlunsplit(parts._replace(query=urlencode(q)))
    if url.startswith("postgres://"):
        url = "postgresql+asyncpg://" + url[len("postgres://"):]
    elif url.startswith("postgresql://"):
        url = "postgresql+asyncpg://" + url[len("postgresql://"):]
    elif url.startswith("sqlite://") and "+aiosqlite" not in url:
        url = "sqlite+aiosqlite://" + url[len("sqlite://"):]
    return url


class Settings:
    def __init__(self):
        env = os.environ
        self.environment = env.get(
            "ENVIRONMENT", env.get("APP_ENV", "production" if env.get("RENDER") else "development"))
        self.database_url = normalize_database_url(
            env.get("DATABASE_URL", "sqlite+aiosqlite:///./aegistrace.db"))
        self.redis_url = env.get("REDIS_URL", "memory://") or "memory://"
        self.jwt_secret = env.get("JWT_SECRET", "")
        if self.environment == "production" and len(self.jwt_secret) < 32:
            raise RuntimeError("JWT_SECRET must be set to >=32 chars in production")
        if not self.jwt_secret:
            log.warning("JWT_SECRET unset - using insecure dev secret. Set JWT_SECRET in production.")
            self.jwt_secret = "aegistrace-dev-only-secret-change-me"
        self.access_ttl_min = min(1440, max(1, int(env.get("ACCESS_TTL_MIN", "30") or "30")))
        self.refresh_ttl_days = min(90, max(1, int(env.get("REFRESH_TTL_DAYS", "14") or "14")))
        self.app_url = env.get("APP_URL", "http://localhost:3000").rstrip("/")
        extra = [o.strip().rstrip("/") for o in env.get("CORS_ORIGINS", "").split(",") if o.strip()]
        origins = ([] if self.environment == "production"
                   else ["http://localhost:3000", "http://127.0.0.1:3000"])
        origins.append(self.app_url)
        origins += [o for o in extra if o != "*"]  # "*" never honoured with credentials
        self.cors_origins = list(dict.fromkeys(o for o in origins if o and o != "*"))
        if self.environment == "production":
            self.cors_origins = [o for o in self.cors_origins
                                 if "://localhost" not in o and "://127.0.0.1" not in o]
        self.cookie_secure = (env["COOKIE_SECURE"].lower() in ("1", "true", "yes")
                              if "COOKIE_SECURE" in env
                              else self.app_url.startswith("https://")
                              or self.environment == "production")
        self.razorpay_key_id = env.get("RAZORPAY_KEY_ID", "")
        self.razorpay_key_secret = env.get("RAZORPAY_KEY_SECRET", "")
        self.razorpay_webhook_secret = env.get("RAZORPAY_WEBHOOK_SECRET", "")
        self.stripe_secret_key = env.get("STRIPE_SECRET_KEY", "")
        self.stripe_webhook_secret = env.get("STRIPE_WEBHOOK_SECRET", "")
        self.stripe_prices = {p: env.get(f"STRIPE_PRICE_{p.upper()}", "")
                              for p in ("starter", "growth", "enterprise")}
        self.bundle_signing_private_key = env.get("BUNDLE_SIGNING_PRIVATE_KEY", "")
        # Seller state for GST place-of-supply split; KA = Karnataka (GST code 29).
        self.seller_state_code = env.get("SELLER_STATE_CODE",
                                         env.get("SUPPLIER_STATE_CODE", "KA")).upper()
        self.seller_gstin = env.get("SELLER_GSTIN", env.get("SUPPLIER_GSTIN", ""))
        self.seed_demo = env.get("SEED_DEMO", "true").lower() in ("1", "true", "yes")
        # Outbound revocation/alert webhooks; tests set this to "disabled".
        self.webhook_delivery = env.get("WEBHOOK_DELIVERY", "enabled").lower()
        # Default per-API-key inspect rate limit (sliding 60s window,
        # in-memory, single-instance). Per-key override: ApiKey.rate_limit_per_minute.
        self.api_key_rate_limit_per_minute = min(
            100000, max(1, int(env.get("API_KEY_RATE_LIMIT_PER_MINUTE", "60") or "60")))
        # Bounded alert-webhook delivery timeout (seconds); failures are
        # recorded and never fail the inspect response.
        self.alert_webhook_timeout_seconds = min(
            30.0, max(0.5, float(env.get("ALERT_WEBHOOK_TIMEOUT_SECONDS", "3") or "3")))
        self.version = "1.0.0"

    @property
    def is_production(self):
        return self.environment == "production"

    @property
    def db_connect_args(self) -> dict:
        if self.database_url.startswith("sqlite"):
            return {"check_same_thread": False}
        if "neon.tech" in self.database_url or "supabase" in self.database_url:
            return {"ssl": True}
        return {}

    @property
    def razorpay_configured(self) -> bool:
        return bool(self.razorpay_key_id and self.razorpay_key_secret)

    @property
    def stripe_configured(self) -> bool:
        return bool(self.stripe_secret_key)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
