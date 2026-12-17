import hashlib
import hmac
import secrets


def create_csrf_token(secret: str) -> str:
    nonce = secrets.token_urlsafe(32)
    signature = hmac.new(
        secret.encode("utf-8"), nonce.encode("ascii"), hashlib.sha256
    ).hexdigest()
    return f"{nonce}.{signature}"


def is_valid_csrf_token(token: str, secret: str) -> bool:
    try:
        nonce, supplied_signature = token.rsplit(".", 1)
    except ValueError:
        return False
    if not nonce or len(nonce) > 128 or len(supplied_signature) != 64:
        return False
    try:
        nonce_bytes = nonce.encode("ascii")
    except UnicodeEncodeError:
        return False
    expected_signature = hmac.new(
        secret.encode("utf-8"), nonce_bytes, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(supplied_signature, expected_signature)
