from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL


class AssessmentWorkerSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    postgres_user: str = "pqc_guard"
    postgres_password: SecretStr
    postgres_db: str = "pqc_guard"
    postgres_host: str = "postgres"
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    poll_interval_seconds: float = Field(
        default=1.0,
        gt=0,
        validation_alias="ASSESSMENT_WORKER_POLL_INTERVAL_SECONDS",
    )
    lease_duration_seconds: int = Field(
        default=90,
        ge=15,
        validation_alias="ASSESSMENT_WORKER_LEASE_DURATION_SECONDS",
    )
    heartbeat_interval_seconds: int = Field(
        default=20,
        ge=1,
        validation_alias="ASSESSMENT_WORKER_HEARTBEAT_INTERVAL_SECONDS",
    )
    max_attempts: int = Field(
        default=4,
        ge=1,
        validation_alias="ASSESSMENT_WORKER_MAX_ATTEMPTS",
    )
    retry_base_seconds: float = Field(
        default=5.0,
        gt=0,
        validation_alias="ASSESSMENT_WORKER_RETRY_BASE_SECONDS",
    )
    retry_max_seconds: float = Field(
        default=300.0,
        gt=0,
        validation_alias="ASSESSMENT_WORKER_RETRY_MAX_SECONDS",
    )

    @property
    def database_url(self) -> URL:
        return URL.create(
            "postgresql+asyncpg",
            username=self.postgres_user,
            password=self.postgres_password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )

    @model_validator(mode="after")
    def validate_worker_timing(self) -> "AssessmentWorkerSettings":
        if self.heartbeat_interval_seconds >= self.lease_duration_seconds:
            raise ValueError(
                "Worker heartbeat interval must be shorter than its lease"
            )
        if self.retry_base_seconds > self.retry_max_seconds:
            raise ValueError("Worker retry base must not exceed its maximum")
        return self
