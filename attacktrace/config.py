import os
from datetime import timedelta


def _normalize_database_url(url: str | None) -> str:
    """Normalize PostgreSQL URLs for SQLAlchemy + psycopg v3 compatibility."""
    if not url:
        if os.environ.get("VERCEL"):
            return "sqlite:////tmp/attacktrace.db"
        return "sqlite:///attacktrace.db"
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql+psycopg://", 1)
    if url.startswith("postgresql://") and "+psycopg" not in url:
        return url.replace("postgresql://", "postgresql+psycopg://", 1)
    return url


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-insecure-key-change-me")
    SQLALCHEMY_DATABASE_URI = _normalize_database_url(os.environ.get("DATABASE_URL"))
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
    }

    # Session & Cookie Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)
    PREFERRED_URL_SCHEME = os.environ.get("PREFERRED_URL_SCHEME", "http")

    # CSRF & Uploads
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_UPLOAD_SIZE_MB", "10")) * 1024 * 1024
    ALLOWED_UPLOAD_EXTENSIONS = {".json", ".csv", ".log", ".txt"}

    # Socket.IO
    SOCKETIO_CORS_ALLOWED_ORIGINS = os.environ.get("SOCKETIO_CORS_ALLOWED_ORIGINS", "*")

    # SOC Defaults
    AGENT_OFFLINE_THRESHOLD_SECONDS = int(os.environ.get("AGENT_OFFLINE_THRESHOLD_SECONDS", "120"))
    CORRELATION_WINDOW_MINUTES = int(os.environ.get("CORRELATION_WINDOW_MINUTES", "30"))
    BASELINE_KNOWN_IPS = os.environ.get(
        "BASELINE_KNOWN_IPS", "127.0.0.1,::1,10.0.0.0/8,192.168.0.0/16"
    )

    # Threat Intelligence
    ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()

    # Open-access mode by default (set AUTH_REQUIRED=true in .env to require login)
    AUTH_REQUIRED = os.environ.get("AUTH_REQUIRED", "false").lower() == "true"

    # Rate Limiting
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True


class TestConfig(Config):
    TESTING = True
    AUTH_REQUIRED = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False
    RATELIMIT_ENABLED = False
    SECRET_KEY = "test-secret-key"
