import asyncio
import ipaddress
import socket
import ssl
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import app.services.scanning.tls as tls_scanning
from app.services.scanning.dns import NonPublicDNSAddressError
from app.services.scanning.tls import TLSInspector


class _FakeSocket:
    def __init__(self) -> None:
        self.closed = False
        self.blocking = True

    def setblocking(self, _blocking: bool) -> None:
        self.blocking = _blocking

    def close(self) -> None:
        self.closed = True


class _FakeTLSObject:
    def __init__(self, certificate_der: bytes) -> None:
        self.certificate_der = certificate_der

    def getpeercert(self, *, binary_form: bool):
        assert binary_form is True
        return self.certificate_der

    def get_unverified_chain(self):
        return []

    def cipher(self):
        return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

    def version(self):
        return "TLSv1.3"


class _FakeWriter:
    def __init__(self, ssl_object: _FakeTLSObject) -> None:
        self.ssl_object = ssl_object
        self.closed = False

    def get_extra_info(self, name: str):
        assert name == "ssl_object"
        return self.ssl_object

    def close(self) -> None:
        self.closed = True


class _MutatingResolver:
    def __init__(self) -> None:
        self.calls = 0

    async def resolve(self, hostname: str):
        assert hostname == "scan.example.org"
        self.calls += 1
        if self.calls > 1:
            return (ipaddress.ip_address("127.0.0.1"),)
        return (ipaddress.ip_address("8.8.8.8"),)


def _certificate(hostname: str) -> bytes:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(hostname)]),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.DER)


def _install_socket_mocks(
    monkeypatch,
    *,
    certificate_der: bytes,
    open_connection=None,
):
    inspector = TLSInspector()
    fake_socket = _FakeSocket()
    socket_creations: list[tuple[int, int, int]] = []
    connection_addresses: list[object] = []
    open_connection_calls: list[dict[str, object]] = []
    writer = _FakeWriter(_FakeTLSObject(certificate_der))

    def create_socket(family: int, kind: int, protocol: int):
        socket_creations.append((family, kind, protocol))
        return fake_socket

    async def connect(_sock, address):
        assert isinstance(_sock, _FakeSocket)
        connection_addresses.append(address)

    async def default_open_connection(sock, context, hostname):
        open_connection_calls.append(
            {"sock": sock, "ssl": context, "server_hostname": hostname}
        )
        return asyncio.StreamReader(), writer

    monkeypatch.setattr(inspector, "_create_socket", create_socket)
    monkeypatch.setattr(inspector, "_connect_socket", connect)
    monkeypatch.setattr(
        inspector,
        "_open_tls_connection",
        open_connection or default_open_connection,
    )
    return (
        inspector,
        socket_creations,
        connection_addresses,
        open_connection_calls,
        writer,
        fake_socket,
    )


@pytest.mark.asyncio
async def test_connection_is_ip_pinned_and_uses_verified_hostname_for_sni(
    monkeypatch,
) -> None:
    inspector, socket_creations, addresses, calls, writer, fake_socket = (
        _install_socket_mocks(
            monkeypatch, certificate_der=_certificate("scan.example.org")
        )
    )
    result = await inspector._attempt(
        "scan.example.org",
        ipaddress.ip_address("8.8.8.8"),
        "TLSv1.3",
        ssl.TLSVersion.TLSv1_3,
        verify_certificate=True,
    )

    assert result.handshake_succeeded is True
    assert result.certificate_hostname_matches is True
    assert socket_creations == [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    ]
    assert addresses == [("8.8.8.8", 443)]
    assert len(calls) == 1
    assert calls[0]["server_hostname"] == "scan.example.org"
    assert calls[0]["sock"] is not None
    assert calls[0]["ssl"].check_hostname is True
    assert calls[0]["ssl"].verify_mode == ssl.CERT_REQUIRED
    assert calls[0]["ssl"].minimum_version == ssl.TLSVersion.TLSv1_3
    assert calls[0]["ssl"].maximum_version == ssl.TLSVersion.TLSv1_3
    assert set(calls[0]) == {"sock", "ssl", "server_hostname"}
    assert writer.closed is True
    assert fake_socket.closed is True


@pytest.mark.asyncio
async def test_ipv4_mapped_ipv6_is_validated_and_connected_as_ipv4(monkeypatch) -> None:
    inspector, socket_creations, addresses, _, _, _ = _install_socket_mocks(
        monkeypatch, certificate_der=_certificate("scan.example.org")
    )

    result = await inspector._attempt(
        "scan.example.org",
        ipaddress.ip_address("::ffff:8.8.8.8"),
        "TLSv1.3",
        ssl.TLSVersion.TLSv1_3,
        verify_certificate=True,
    )

    assert result.address == "8.8.8.8"
    assert socket_creations == [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    ]
    assert addresses == [("8.8.8.8", 443)]


@pytest.mark.asyncio
async def test_unvalidated_private_address_never_reaches_socket_creation(
    monkeypatch,
) -> None:
    inspector, socket_creations, addresses, _, _, _ = _install_socket_mocks(
        monkeypatch, certificate_der=_certificate("scan.example.org")
    )

    with pytest.raises(NonPublicDNSAddressError):
        await inspector._attempt(
            "scan.example.org",
            ipaddress.ip_address("127.0.0.1"),
            "TLSv1.3",
            ssl.TLSVersion.TLSv1_3,
            verify_certificate=True,
        )

    assert socket_creations == []
    assert addresses == []


@pytest.mark.asyncio
async def test_dns_rebinding_cannot_change_the_pinned_scan_address(
    monkeypatch,
) -> None:
    resolver = _MutatingResolver()
    inspector = TLSInspector(resolver=resolver)
    probed_addresses: list[str] = []
    probed_versions: list[str] = []

    async def record_probe(hostname, address, version_name, version):
        assert hostname == "scan.example.org"
        assert version in {ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3}
        probed_addresses.append(str(address))
        probed_versions.append(version_name)
        return tls_scanning.TLSProbeResult(
            address=str(address),
            attempted_tls_version=version_name,
            observed_at=datetime.now(timezone.utc),
            handshake_succeeded=False,
            failure_code="tls_handshake_failed",
        )

    monkeypatch.setattr(inspector, "_probe_version", record_probe)
    results = await inspector.scan("scan.example.org")

    assert resolver.calls == 1
    assert probed_addresses == ["8.8.8.8", "8.8.8.8"]
    assert probed_versions == ["TLSv1.2", "TLSv1.3"]
    assert all(result.address == "8.8.8.8" for result in results)


@pytest.mark.asyncio
async def test_connection_timeout_is_bounded_and_reported(monkeypatch) -> None:
    inspector, _, _, _, _, fake_socket = _install_socket_mocks(
        monkeypatch, certificate_der=_certificate("scan.example.org")
    )
    monkeypatch.setattr(tls_scanning, "TLS_CONNECT_TIMEOUT_SECONDS", 0.01)

    async def delayed_connect(sock, address):
        assert isinstance(sock, _FakeSocket)
        assert address == ("8.8.8.8", 443)
        await asyncio.sleep(0.1)

    monkeypatch.setattr(inspector, "_connect_socket", delayed_connect)
    result = await inspector._attempt(
        "scan.example.org",
        ipaddress.ip_address("8.8.8.8"),
        "TLSv1.2",
        ssl.TLSVersion.TLSv1_2,
        verify_certificate=True,
    )

    assert result.handshake_succeeded is False
    assert result.failure_code == "connection_timeout"
    assert result.connection_time_ms is not None
    assert fake_socket.closed is True


@pytest.mark.asyncio
async def test_tls_handshake_timeout_is_bounded_and_reported(monkeypatch) -> None:
    inspector, _, _, _, _, fake_socket = _install_socket_mocks(
        monkeypatch, certificate_der=_certificate("scan.example.org")
    )
    monkeypatch.setattr(tls_scanning, "TLS_HANDSHAKE_TIMEOUT_SECONDS", 0.01)

    async def delayed_handshake(sock, context, hostname):
        assert isinstance(sock, _FakeSocket)
        assert context.check_hostname is True
        assert hostname == "scan.example.org"
        await asyncio.sleep(0.3)

    monkeypatch.setattr(inspector, "_open_tls_connection", delayed_handshake)
    result = await inspector._attempt(
        "scan.example.org",
        ipaddress.ip_address("8.8.8.8"),
        "TLSv1.2",
        ssl.TLSVersion.TLSv1_2,
        verify_certificate=True,
    )

    assert result.handshake_succeeded is False
    assert result.failure_code == "tls_handshake_timeout"
    assert fake_socket.closed is True


@pytest.mark.asyncio
async def test_tls_handshake_failure_is_not_reported_as_success(monkeypatch) -> None:
    inspector, _, _, _, _, _ = _install_socket_mocks(
        monkeypatch, certificate_der=_certificate("scan.example.org")
    )

    async def failed_handshake(sock, context, hostname):
        assert isinstance(sock, _FakeSocket)
        assert context.check_hostname is True
        assert hostname == "scan.example.org"
        raise ssl.SSLError("test handshake failure")

    monkeypatch.setattr(inspector, "_open_tls_connection", failed_handshake)
    result = await inspector._attempt(
        "scan.example.org",
        ipaddress.ip_address("8.8.8.8"),
        "TLSv1.2",
        ssl.TLSVersion.TLSv1_2,
        verify_certificate=True,
    )

    assert result.handshake_succeeded is False
    assert result.failure_code == "tls_handshake_failed"
    assert result.negotiated_tls_version is None


@pytest.mark.asyncio
async def test_certificate_verification_failure_uses_safe_diagnostic_probe(
    monkeypatch,
) -> None:
    inspector, _, addresses, calls, _, _ = _install_socket_mocks(
        monkeypatch, certificate_der=_certificate("other.example.org")
    )
    call_index = 0

    async def reject_then_diagnose(sock, context, hostname):
        nonlocal call_index
        calls.append(
            {"sock": sock, "ssl": context, "server_hostname": hostname}
        )
        call_index += 1
        if call_index == 1:
            raise ssl.SSLCertVerificationError(1, "certificate verify failed")
        return asyncio.StreamReader(), _FakeWriter(
            _FakeTLSObject(_certificate("other.example.org"))
        )

    monkeypatch.setattr(inspector, "_open_tls_connection", reject_then_diagnose)
    result = await inspector._probe_version(
        "scan.example.org",
        ipaddress.ip_address("8.8.8.8"),
        "TLSv1.3",
        ssl.TLSVersion.TLSv1_3,
    )

    assert result.handshake_succeeded is False
    assert result.failure_code == "certificate_verification_failed"
    assert result.diagnostic_handshake_succeeded is True
    assert result.certificate_verified is False
    assert result.certificate_hostname_matches is False
    assert result.certificate is not None
    assert len(addresses) == 2
    assert calls[0]["ssl"].verify_mode == ssl.CERT_REQUIRED
    assert calls[1]["ssl"].verify_mode == ssl.CERT_NONE
    assert all(call["server_hostname"] == "scan.example.org" for call in calls)
