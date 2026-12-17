from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt
import pytest

from app.core.config import Settings
from app.security.tokens import (
    InvalidAccessTokenError,
    create_access_token,
    decode_access_token,
)


def _settings() -> Settings:
    return Settings(
        _env_file=None,
        jwt_secret_key="j" * 48,
        csrf_secret_key="c" * 48,
        ownership_verification_key="o" * 48,
    )


def test_access_token_round_trip_and_signature_validation() -> None:
    settings = _settings()
    user_id = uuid4()
    token, _ = create_access_token(user_id, settings)

    assert decode_access_token(token, settings) == user_id

    header, payload, signature = token.split(".")
    tampered = f"{header}.{payload}.{('A' if signature[0] != 'A' else 'B')}{signature[1:]}"
    with pytest.raises(InvalidAccessTokenError):
        decode_access_token(tampered, settings)


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "wrong-issuer", "aud": "pqc-guard-api"},
        {"iss": "pqc-guard", "aud": "wrong-audience"},
        {
            "iss": "pqc-guard",
            "aud": "pqc-guard-api",
            "exp": datetime.now(timezone.utc) - timedelta(minutes=1),
        },
    ],
)
def test_access_token_rejects_invalid_claims(claims: dict[str, object]) -> None:
    settings = _settings()
    now = datetime.now(timezone.utc)
    payload: dict[str, object] = {
        "sub": str(uuid4()),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    payload.update(claims)
    token = jwt.encode(payload, settings.jwt_signing_secret, algorithm="HS256")

    with pytest.raises(InvalidAccessTokenError):
        decode_access_token(token, settings)


def test_access_token_rejects_unlisted_algorithm() -> None:
    settings = _settings()
    token = jwt.encode(
        {
            "sub": str(uuid4()),
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
        },
        settings.jwt_signing_secret,
        algorithm="HS384",
    )

    with pytest.raises(InvalidAccessTokenError):
        decode_access_token(token, settings)


def test_production_settings_require_https_secrets_and_proxy_allowlist() -> None:
    settings = Settings(
        _env_file=None,
        environment="production",
        jwt_secret_key="j" * 48,
        csrf_secret_key="c" * 48,
        ownership_verification_key="o" * 48,
        cookie_secure=True,
        https_required=True,
        trusted_origins="https://app.example",
        trusted_proxy_cidrs="10.20.0.4/32",
    )
    assert settings.secure_cookies is True
    assert settings.trusted_origin_list == ["https://app.example"]

    with pytest.raises(ValueError, match="secure cookies and HTTPS"):
        Settings(
            _env_file=None,
            environment="production",
            jwt_secret_key="j" * 48,
            csrf_secret_key="c" * 48,
            ownership_verification_key="o" * 48,
            cookie_secure=False,
            https_required=True,
            trusted_origins="https://app.example",
            trusted_proxy_cidrs="10.20.0.4/32",
        )

    with pytest.raises(ValueError, match="exact IP addresses"):
        Settings(
            _env_file=None,
            trusted_proxy_cidrs="10.20.0.0/24",
        )

    with pytest.raises(ValueError, match="ownership_verification_key"):
        Settings(
            _env_file=None,
            environment="production",
            jwt_secret_key="j" * 48,
            csrf_secret_key="c" * 48,
            cookie_secure=True,
            https_required=True,
            trusted_origins="https://app.example",
            trusted_proxy_cidrs="10.20.0.4/32",
        )
