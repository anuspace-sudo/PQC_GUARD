import hmac

from fastapi import HTTPException, Request, status

from app.security.csrf import is_valid_csrf_token


async def require_csrf(request: Request) -> None:
    settings = request.app.state.settings
    origin = request.headers.get("origin", "")
    if not origin or origin not in settings.trusted_origin_list:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Request origin is not allowed",
        )

    cookie_token = request.cookies.get("pqc_csrf", "")
    header_token = request.headers.get("x-csrf-token", "")
    if (
        not cookie_token
        or not header_token
        or not hmac.compare_digest(cookie_token, header_token)
        or not is_valid_csrf_token(header_token, settings.csrf_signing_secret)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token is invalid",
        )
