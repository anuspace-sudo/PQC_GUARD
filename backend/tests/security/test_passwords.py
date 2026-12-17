from app.schemas.auth import RegisterRequest
from app.security.passwords import PasswordService


def test_password_hashing_uses_argon2id_and_verifies_password() -> None:
    service = PasswordService()
    password_hash = service.hash("long-passphrase-for-this-test")

    assert password_hash.startswith("$argon2id$")
    assert service.verify(password_hash, "long-passphrase-for-this-test")
    assert not service.verify(password_hash, "incorrect-passphrase")


def test_registration_password_policy_rejects_short_or_blank_passwords() -> None:
    for password in ("short", "            "):
        try:
            RegisterRequest(email="person@example.com", password=password)
        except ValueError:
            continue
        raise AssertionError("Invalid password was accepted")

    RegisterRequest(email="person@example.com", password="valid passphrase 123")
