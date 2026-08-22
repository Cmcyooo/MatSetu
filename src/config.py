"""
ChainVote Identity Realm - Configuration Management
Research / Academic Prototype Configuration Module
"""

from typing import Literal
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="CHAINVOTE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # General Application Settings
    APP_NAME: str = "ChainVote Identity Realm (Research Prototype)"
    APP_VERSION: str = "0.2.0-PROTOTYPE"
    ENV: Literal["development", "test", "production"] = "development"
    DEBUG: bool = True

    # Database Configuration
    DATABASE_URL: str = "sqlite:///./chainvote_identity.db"

    # Session & Security Settings
    SESSION_SECRET_KEY: str = (
        "prototype_insecure_development_secret_key_change_me_in_production_32b"
    )
    SESSION_LIFETIME_SECONDS: int = 1800  # 30 minutes
    MFA_CHALLENGE_LIFETIME_SECONDS: int = 300  # 5 minutes

    # Rate Limiting & Account Lockout
    MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    LOCKOUT_DURATION_SECONDS: int = 300  # 5 minutes
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    RATE_LIMIT_MAX_REQUESTS: int = 30

    # Argon2id Parameter Configuration (Compliant with OWASP Password Hashing Guidelines)
    ARGON2_TIME_COST: int = 3
    ARGON2_MEMORY_COST: int = 65536  # 64 MB
    ARGON2_PARALLELISM: int = 4
    ARGON2_HASH_LEN: int = 32
    ARGON2_SALT_LEN: int = 16


settings = Settings()
