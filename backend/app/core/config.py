import ipaddress
import secrets
from functools import lru_cache
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    app_name: str = "PQC Guard"
    environment: str = "development"
    log_level: str = "INFO"
    postgres_user: str = "pqc_guard"
    postgres_password: str = ""
    postgres_db: str = "pqc_guard"
    postgres_host: str = "localhost"
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    redis_url: str = "redis://localhost:6379/0"
    cache_ttl_seconds: int = Field(default=300, ge=1)
    jwt_secret_key: SecretStr | None = None
    csrf_secret_key: SecretStr | None = None
    ownership_verification_key: SecretStr | None = None
    jwt_issuer: str = "pqc-guard"
    jwt_audience: str = "pqc-guard-api"
    access_token_ttl_seconds: int = Field(default=900, ge=60, le=3600)
    auth_cookie_name: str = "pqc_access"
    cookie_secure: bool | None = None
    https_required: bool = False
    trusted_origins: str = (
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:8080,http://127.0.0.1:8080"
    )
    trusted_proxy_cidrs: str = ""
    login_rate_limit: int = Field(default=5, ge=1)
    registration_rate_limit: int = Field(default=3, ge=1)
    admin_recovery_rate_limit: int = Field(default=3, ge=1)
    ownership_verification_rate_limit: int = Field(default=5, ge=1)
    assessment_rate_limit: int = Field(default=5, ge=1)
    local_lab_assessment_rate_limit: int = Field(default=3, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    admin_recovery_secret: SecretStr | None = None
    local_lab_network_subnet: str = "172.29.0.0/24"
    local_lab_juice_shop_address: str = "172.29.0.10"
    local_lab_timeout_seconds: int = Field(default=5, ge=1, le=10)
    local_lab_max_response_header_bytes: int = Field(
        default=65536, ge=1024, le=65536
    )

    @property
    def database_url(self) -> URL:
        return URL.create(
            "postgresql+asyncpg",
            username=self.postgres_user,
            password=self.postgres_password,
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )

    @property
    def trusted_origin_list(self) -> list[str]:
        return [
            origin.strip().rstrip("/")
            for origin in self.trusted_origins.split(",")
            if origin.strip()
        ]

    @property
    def trusted_proxy_networks(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        return tuple(
            ipaddress.ip_network(value.strip(), strict=False)
            for value in self.trusted_proxy_cidrs.split(",")
            if value.strip()
        )

    @property
    def secure_cookies(self) -> bool:
        return self.cookie_secure if self.cookie_secure is not None else False

    @property
    def jwt_signing_secret(self) -> str:
        if self.jwt_secret_key is None:
            raise RuntimeError("JWT signing secret is not configured")
        return self.jwt_secret_key.get_secret_value()

    @property
    def csrf_signing_secret(self) -> str:
        if self.csrf_secret_key is None:
            raise RuntimeError("CSRF signing secret is not configured")
        return self.csrf_secret_key.get_secret_value()

    @model_validator(mode="after")
    def validate_auth_configuration(self) -> "Settings":
        try:
            local_lab_network = ipaddress.ip_network(
                self.local_lab_network_subnet, strict=True
            )
            local_lab_address = ipaddress.ip_address(
                self.local_lab_juice_shop_address
            )
        except ValueError as exc:
            raise ValueError("Local lab network configuration is invalid") from exc
        if (
            not isinstance(local_lab_network, ipaddress.IPv4Network)
            or not local_lab_network.is_private
            or not isinstance(local_lab_address, ipaddress.IPv4Address)
            or local_lab_address not in local_lab_network
            or local_lab_address in {
                local_lab_network.network_address,
                local_lab_network.broadcast_address,
            }
            or not local_lab_address.is_private
            or local_lab_address.is_loopback
            or local_lab_address.is_link_local
            or local_lab_address.is_multicast
            or local_lab_address.is_reserved
        ):
            raise ValueError(
                "Local lab target must be a private IPv4 address in its network"
            )

        environment = self.environment.strip().lower()
        if environment not in {"development", "test", "production"}:
            raise ValueError("ENVIRONMENT must be development, test, or production")
        is_production = environment == "production"
        for field_name in ("jwt_secret_key", "csrf_secret_key"):
            secret = getattr(self, field_name)
            if secret is None or not secret.get_secret_value():
                if is_production:
                    raise ValueError(f"{field_name} must be configured in production")
                setattr(self, field_name, SecretStr(secrets.token_urlsafe(48)))
            elif len(secret.get_secret_value().encode("utf-8")) < 32:
                raise ValueError(f"{field_name} must contain at least 32 bytes")

        recovery_secret = self.admin_recovery_secret
        if recovery_secret is not None:
            recovery_secret_value = recovery_secret.get_secret_value()
            if not recovery_secret_value:
                self.admin_recovery_secret = None
            elif len(recovery_secret_value.encode("utf-8")) < 32:
                raise ValueError("admin_recovery_secret must contain at least 32 bytes")

        ownership_key = self.ownership_verification_key
        if ownership_key is None or not ownership_key.get_secret_value():
            if is_production:
                raise ValueError(
                    "ownership_verification_key must be configured in production"
                )
            self.ownership_verification_key = SecretStr(secrets.token_urlsafe(48))
        elif len(ownership_key.get_secret_value().encode("utf-8")) < 32:
            raise ValueError(
                "ownership_verification_key must contain at least 32 bytes"
            )

        if any(
            network.prefixlen != network.max_prefixlen
            for network in self.trusted_proxy_networks
        ):
            raise ValueError(
                "Trusted proxies must be configured as exact IP addresses"
            )
        if self.cookie_secure is None:
            self.cookie_secure = is_production
        if is_production:
            if not self.cookie_secure or not self.https_required:
                raise ValueError("Production requires secure cookies and HTTPS")
            if not self.trusted_proxy_networks:
                raise ValueError("Production requires configured trusted proxy CIDRs")
            if not self.trusted_origin_list or any(
                not origin.startswith("https://") for origin in self.trusted_origin_list
            ):
                raise ValueError("Production trusted origins must use HTTPS")

        if any(origin == "*" for origin in self.trusted_origin_list):
            raise ValueError("Wildcard trusted origins are not allowed")
        for origin in self.trusted_origin_list:
            parsed_origin = urlsplit(origin)
            if (
                parsed_origin.scheme not in {"http", "https"}
                or not parsed_origin.netloc
                or parsed_origin.username is not None
                or parsed_origin.password is not None
                or parsed_origin.path
                or parsed_origin.query
                or parsed_origin.fragment
            ):
                raise ValueError("Trusted origins must be exact HTTP(S) origins")
        for network in self.trusted_proxy_networks:
            if network.version not in (4, 6):
                raise ValueError("Trusted proxy CIDRs must be IPv4 or IPv6 networks")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
