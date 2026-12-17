import asyncio

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.services.local_lab import LocalLabInspector


class _FakeReader:
    def __init__(self, response_headers: bytes) -> None:
        self.response_headers = response_headers
        self.separator: bytes | None = None

    async def readuntil(self, separator: bytes) -> bytes:
        self.separator = separator
        return self.response_headers


class _FakeWriter:
    def __init__(self) -> None:
        self.request = b""
        self.closed = False

    def write(self, data: bytes) -> None:
        self.request += data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


def _settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "_env_file": None,
        "environment": "test",
        "local_lab_network_subnet": "172.29.0.0/24",
        "local_lab_juice_shop_address": "172.29.0.10",
        "local_lab_max_response_header_bytes": 1024,
    }
    values.update(overrides)
    return Settings(**values)


@pytest.mark.asyncio
async def test_inspector_pins_single_http_request_and_limits_response_headers() -> None:
    reader = _FakeReader(
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Security-Policy: default-src 'self'\r\n"
        b"X-Content-Type-Options: nosniff\r\n\r\n"
    )
    writer = _FakeWriter()
    connections: list[tuple[str, int, int]] = []

    async def connector(host: str, port: int, *, limit: int):
        connections.append((host, port, limit))
        return reader, writer

    result = await LocalLabInspector(
        _settings(local_lab_timeout_seconds=2),
        connector,
    ).inspect()

    assert connections == [("172.29.0.10", 3000, 1024)]
    assert reader.separator == b"\r\n\r\n"
    assert writer.request.startswith(b"GET / HTTP/1.1\r\n")
    assert b"Connection: close\r\n" in writer.request
    assert writer.closed is True
    assert result.status == "completed"
    assert result.result["connectivity"] == "reachable"
    assert result.result["http_status_code"] == 200
    assert result.result["response_body_read"] is False
    assert result.result["security_headers"]["content-security-policy"] == "present"
    assert result.result["security_headers"]["x-frame-options"] == "missing"
    assert result.result["tls_assessment"] == "not_assessed"
    assert result.result["cryptographic_inventory"] == "not_performed"
    assert result.result["pqc_compatibility"] == "not_assessed"


@pytest.mark.asyncio
async def test_inspector_observes_redirect_without_following_or_storing_location() -> None:
    reader = _FakeReader(
        b"HTTP/1.1 302 Found\r\n"
        b"Location: http://169.254.169.254/latest/meta-data/\r\n\r\n"
    )
    writer = _FakeWriter()
    connection_count = 0

    async def connector(host: str, port: int, *, limit: int):
        nonlocal connection_count
        connection_count += 1
        return reader, writer

    result = await LocalLabInspector(_settings(), connector).inspect()

    assert connection_count == 1
    assert result.status == "completed"
    assert result.result["redirect_observed"] is True
    assert "169.254.169.254" not in repr(result.result)


@pytest.mark.asyncio
async def test_inspector_enforces_an_overall_timeout() -> None:
    async def slow_connector(host: str, port: int, *, limit: int):
        await asyncio.sleep(2)
        raise AssertionError("connection should have timed out")

    result = await LocalLabInspector(
        _settings(local_lab_timeout_seconds=1),
        slow_connector,
    ).inspect()

    assert result.status == "failed"
    assert result.failure_code == "target_timeout"
    assert result.result["connectivity"] == "unreachable"


@pytest.mark.asyncio
async def test_oversized_response_headers_fail_without_falsely_marking_target_unreachable() -> None:
    reader = _FakeReader(b"")
    writer = _FakeWriter()

    async def connector(host: str, port: int, *, limit: int):
        async def oversized_read(_separator: bytes) -> bytes:
            raise asyncio.LimitOverrunError("response headers too large", limit)

        reader.readuntil = oversized_read
        return reader, writer

    result = await LocalLabInspector(_settings(), connector).inspect()

    assert result.status == "failed"
    assert result.failure_code == "response_headers_too_large"
    assert result.result["connectivity"] == "reachable"


@pytest.mark.parametrize(
    ("subnet", "address"),
    [
        ("172.29.0.0/24", "169.254.169.254"),
        ("172.29.0.0/24", "8.8.8.8"),
        ("172.29.0.0/24", "127.0.0.1"),
        ("172.29.0.0/24", "172.30.0.10"),
    ],
)
def test_local_lab_target_configuration_rejects_non_lab_addresses(
    subnet: str,
    address: str,
) -> None:
    with pytest.raises(ValidationError):
        _settings(
            local_lab_network_subnet=subnet,
            local_lab_juice_shop_address=address,
        )
