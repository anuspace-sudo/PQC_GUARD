import ipaddress
from typing import Any

from starlette.responses import JSONResponse


class LocalLabNetworkGuardMiddleware:
    def __init__(self, app: Any, network: str) -> None:
        self.app = app
        self.network = ipaddress.ip_network(network, strict=True)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            client = scope.get("client")
            if client is not None:
                try:
                    peer = ipaddress.ip_address(client[0])
                except ValueError:
                    peer = None
                if (
                    peer is not None
                    and peer.version == self.network.version
                    and peer in self.network
                ):
                    response = JSONResponse(
                        {"detail": "Requests from the local lab network are blocked"},
                        status_code=403,
                    )
                    await response(scope, receive, send)
                    return
        await self.app(scope, receive, send)
