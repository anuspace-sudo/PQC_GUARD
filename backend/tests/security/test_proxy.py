import ipaddress

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from app.security.proxy import TrustedProxyMiddleware


async def show_client(request: Request) -> JSONResponse:
    return JSONResponse(
        {"client": request.client.host, "scheme": request.url.scheme}
    )


def _application(
    *,
    networks: tuple[ipaddress.IPv4Network, ...],
    require_https: bool = False,
) -> Starlette:
    application = Starlette(routes=[Route("/", show_client)])
    application.add_middleware(
        TrustedProxyMiddleware,
        trusted_networks=networks,
        require_https=require_https,
    )
    return application


@pytest.mark.asyncio
async def test_untrusted_peer_cannot_spoof_forwarded_headers() -> None:
    application = _application(
        networks=(ipaddress.ip_network("172.30.0.10/32"),)
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=application, client=("172.30.0.11", 50000)
        ),
        base_url="http://test",
    ) as client:
        response = await client.get(
            "/",
            headers={
                "X-Forwarded-For": "127.0.0.1",
                "X-Forwarded-Proto": "https",
            },
        )

    assert response.json() == {"client": "172.30.0.11", "scheme": "http"}


@pytest.mark.asyncio
async def test_configured_proxy_may_supply_forwarded_address_and_scheme() -> None:
    application = _application(
        networks=(ipaddress.ip_network("172.30.0.10/32"),)
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=application, client=("172.30.0.10", 50000)
        ),
        base_url="http://test",
    ) as client:
        response = await client.get(
            "/",
            headers={
                "X-Forwarded-For": "203.0.113.8",
                "X-Forwarded-Proto": "https",
            },
        )

    assert response.json() == {"client": "203.0.113.8", "scheme": "https"}


@pytest.mark.asyncio
async def test_https_requirement_rejects_plain_http() -> None:
    application = _application(networks=(), require_https=True)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        response = await client.get("/")

    assert response.status_code == 426
