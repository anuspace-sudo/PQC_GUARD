import ipaddress
from collections.abc import Iterable
from typing import Any

from starlette.datastructures import Headers
from starlette.responses import PlainTextResponse


class TrustedProxyMiddleware:
    def __init__(
        self,
        app: Any,
        trusted_networks: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network],
        require_https: bool = False,
    ) -> None:
        self.app = app
        self.trusted_networks = tuple(trusted_networks)
        self.require_https = require_https

    def _is_trusted(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return any(
            address.version == network.version and address in network
            for network in self.trusted_networks
        )

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        if client is not None:
            try:
                peer_address = ipaddress.ip_address(client[0])
            except ValueError:
                peer_address = None

            if peer_address is not None and self._is_trusted(peer_address):
                headers = Headers(scope=scope)
                forwarded_for = headers.get("x-forwarded-for")
                if forwarded_for:
                    try:
                        chain = [
                            ipaddress.ip_address(value.strip())
                            for value in forwarded_for.split(",")
                        ]
                    except ValueError:
                        response = PlainTextResponse(
                            "Invalid forwarded client address", status_code=400
                        )
                        await response(scope, receive, send)
                        return
                    for address in reversed(chain):
                        if not self._is_trusted(address):
                            scope["client"] = (str(address), client[1])
                            break

                forwarded_proto = headers.get("x-forwarded-proto")
                if forwarded_proto:
                    if "," in forwarded_proto or forwarded_proto not in ("http", "https"):
                        response = PlainTextResponse(
                            "Invalid forwarded protocol", status_code=400
                        )
                        await response(scope, receive, send)
                        return
                    scope["scheme"] = forwarded_proto

        if self.require_https and scope.get("scheme") != "https":
            response = PlainTextResponse("HTTPS is required", status_code=426)
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)
