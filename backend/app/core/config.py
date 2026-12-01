from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "CTI Vulnerability Intelligence Platform"
    mongo_uri: str = "mongodb://localhost:27017"
    mongo_db: str = "cti"
    redis_url: str = "redis://localhost:6379/0"

    jwt_secret: str = "dev-insecure-secret-change-me-please-32b"
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 60
    secrets_encryption_key: str = ""
    cors_origins: str = "http://localhost:5173"

    admin_username: str = "admin"
    admin_password: str = "ChangeMe!2026"
    admin_email: str = "admin@example.local"

    nvd_api_key: str = ""
    github_token: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""

    nvd_initial_days: int = 7
    http_timeout_seconds: float = 60.0
    rate_limit_per_minute: int = 300
    login_rate_limit_per_minute: int = 10

    @property
    def cors_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
