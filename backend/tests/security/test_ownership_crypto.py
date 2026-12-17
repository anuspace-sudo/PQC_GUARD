import pytest
from uuid import uuid4

from app.core.config import Settings
from app.services.ownership.verification import (
    WebsiteChallengeEncryptionError,
    _decrypt_token,
    _encrypt_token,
)


def test_verification_token_is_encrypted_and_authenticated() -> None:
    settings = Settings(
        _env_file=None,
        ownership_verification_key="ownership-key-" * 4,
    )
    website_id = uuid4()
    challenge_id = uuid4()
    requester_id = uuid4()
    token = "cryptographically-random-verification-token"

    ciphertext = _encrypt_token(
        token, settings, website_id, challenge_id, requester_id
    )

    assert token not in ciphertext
    assert (
        _decrypt_token(
            ciphertext, settings, website_id, challenge_id, requester_id
        )
        == token
    )
    with pytest.raises(WebsiteChallengeEncryptionError):
        _decrypt_token(
            ciphertext, settings, website_id, challenge_id, uuid4()
        )
