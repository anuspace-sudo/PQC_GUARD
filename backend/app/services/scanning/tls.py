import asyncio
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Final

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed25519,
    ed448,
    rsa,
)
from cryptography.x509.oid import NameOID

from app.services.scanning.dns import (
    IPAddress,
    PublicDNSResolver,
    canonicalize_hostname,
    validate_public_address,
)

TLS_CONNECT_TIMEOUT_SECONDS: Final = 2.0
TLS_HANDSHAKE_TIMEOUT_SECONDS: Final = 3.0
TLS_SCAN_TIMEOUT_SECONDS: Final = 45.0
MAX_CONCURRENT_TLS_PROBES: Final = 2
MAX_CERTIFICATE_CHAIN_LENGTH: Final = 8
MAX_CERTIFICATE_NAMES: Final = 16

_TLS_VERSIONS: Final = (
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)


class TLSScanError(RuntimeError):
    pass


class TLSScanTimeoutError(TLSScanError):
    pass


@dataclass(frozen=True)
class TLSProbeResult:
    address: str
    attempted_tls_version: str
    observed_at: datetime
    handshake_succeeded: bool
    negotiated_tls_version: str | None = None
    cipher_suite: dict[str, object] | None = None
    connection_time_ms: float | None = None
    handshake_time_ms: float | None = None
    failure_code: str | None = None
    certificate: dict[str, object] | None = None
    certificate_chain: dict[str, object] | None = None
    certificate_hostname_matches: bool | None = None
    certificate_verified: bool | None = None
    diagnostic_handshake_succeeded: bool | None = None
    diagnostic_connection_time_ms: float | None = None
    diagnostic_handshake_time_ms: float | None = None


class TLSInspector:
    def __init__(
        self,
        resolver: PublicDNSResolver | None = None,
        *,
        scan_timeout_seconds: float = TLS_SCAN_TIMEOUT_SECONDS,
        max_concurrent_probes: int = MAX_CONCURRENT_TLS_PROBES,
    ) -> None:
        if scan_timeout_seconds <= 0 or max_concurrent_probes < 1:
            raise ValueError("TLS scan limits must be positive")
        self._resolver = resolver or PublicDNSResolver()
        self._scan_timeout_seconds = scan_timeout_seconds
        self._max_concurrent_probes = max_concurrent_probes

    def _create_socket(
        self, family: int, kind: int, protocol: int
    ) -> socket.socket:
        return socket.socket(family, kind, protocol)

    async def _connect_socket(
        self,
        sock: socket.socket,
        address: tuple[str, int] | tuple[str, int, int, int],
    ) -> None:
        await asyncio.get_running_loop().sock_connect(sock, address)

    async def _open_tls_connection(
        self, sock: socket.socket, context: ssl.SSLContext, hostname: str
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await asyncio.open_connection(
            sock=sock,
            ssl=context,
            server_hostname=hostname,
            ssl_handshake_timeout=TLS_HANDSHAKE_TIMEOUT_SECONDS,
        )

    async def scan(self, hostname: str) -> tuple[TLSProbeResult, ...]:
        target = canonicalize_hostname(hostname)
        async def execute_scan() -> tuple[TLSProbeResult, ...]:
            addresses = await self._resolver.resolve(target)
            semaphore = asyncio.Semaphore(self._max_concurrent_probes)

            async def limited_probe(
                address: IPAddress, version_name: str, version: ssl.TLSVersion
            ) -> TLSProbeResult:
                async with semaphore:
                    return await self._probe_version(
                        target, address, version_name, version
                    )

            tasks = [
                limited_probe(address, version_name, version)
                for address in addresses
                for version_name, version in _TLS_VERSIONS
            ]
            return tuple(await asyncio.gather(*tasks))

        try:
            return await asyncio.wait_for(
                execute_scan(), timeout=self._scan_timeout_seconds
            )
        except asyncio.TimeoutError as exc:
            raise TLSScanTimeoutError("TLS scan exceeded its total time limit") from exc

    async def _probe_version(
        self,
        hostname: str,
        address: IPAddress,
        version_name: str,
        version: ssl.TLSVersion,
    ) -> TLSProbeResult:
        verified = await self._attempt(
            hostname, address, version_name, version, verify_certificate=True
        )
        if verified.failure_code != "certificate_verification_failed":
            return verified

        diagnostic = await self._attempt(
            hostname, address, version_name, version, verify_certificate=False
        )
        return replace(
            verified,
            observed_at=(
                diagnostic.observed_at
                if diagnostic.handshake_succeeded
                else verified.observed_at
            ),
            negotiated_tls_version=diagnostic.negotiated_tls_version,
            cipher_suite=diagnostic.cipher_suite,
            certificate=diagnostic.certificate,
            certificate_chain=diagnostic.certificate_chain,
            certificate_hostname_matches=diagnostic.certificate_hostname_matches,
            certificate_verified=False,
            diagnostic_handshake_succeeded=diagnostic.handshake_succeeded,
            diagnostic_connection_time_ms=diagnostic.connection_time_ms,
            diagnostic_handshake_time_ms=diagnostic.handshake_time_ms,
        )

    async def _attempt(
        self,
        hostname: str,
        address: IPAddress,
        version_name: str,
        version: ssl.TLSVersion,
        *,
        verify_certificate: bool,
    ) -> TLSProbeResult:
        observed_at = datetime.now(timezone.utc)
        address = validate_public_address(address)
        address_text = str(address)
        sock: socket.socket | None = None
        writer: asyncio.StreamWriter | None = None
        connect_started = time.monotonic()
        try:
            family = (
                socket.AF_INET
                if isinstance(address, ipaddress.IPv4Address)
                else socket.AF_INET6
            )
            sock = self._create_socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
            sock.setblocking(False)
            try:
                await asyncio.wait_for(
                    self._connect_socket(sock, _socket_address(address)),
                    timeout=TLS_CONNECT_TIMEOUT_SECONDS,
                )
            except asyncio.TimeoutError:
                return _failure(
                    address_text,
                    version_name,
                    observed_at,
                    "connection_timeout",
                    connection_time_ms=_elapsed_ms(connect_started),
                )
            except OSError:
                return _failure(
                    address_text,
                    version_name,
                    observed_at,
                    "connection_failed",
                    connection_time_ms=_elapsed_ms(connect_started),
                )

            connection_time_ms = _elapsed_ms(connect_started)
            context = _client_context(version, verify_certificate)
            handshake_started = time.monotonic()
            try:
                _, writer = await asyncio.wait_for(
                    self._open_tls_connection(sock, context, hostname),
                    timeout=TLS_HANDSHAKE_TIMEOUT_SECONDS + 0.1,
                )
            except ssl.SSLCertVerificationError:
                return _failure(
                    address_text,
                    version_name,
                    observed_at,
                    "certificate_verification_failed",
                    connection_time_ms=connection_time_ms,
                    handshake_time_ms=_elapsed_ms(handshake_started),
                )
            except asyncio.TimeoutError:
                return _failure(
                    address_text,
                    version_name,
                    observed_at,
                    "tls_handshake_timeout",
                    connection_time_ms=connection_time_ms,
                    handshake_time_ms=_elapsed_ms(handshake_started),
                )
            except ssl.SSLError:
                return _failure(
                    address_text,
                    version_name,
                    observed_at,
                    "tls_handshake_failed",
                    connection_time_ms=connection_time_ms,
                    handshake_time_ms=_elapsed_ms(handshake_started),
                )
            except OSError:
                return _failure(
                    address_text,
                    version_name,
                    observed_at,
                    "connection_failed",
                    connection_time_ms=connection_time_ms,
                    handshake_time_ms=_elapsed_ms(handshake_started),
                )

            handshake_time_ms = _elapsed_ms(handshake_started)
            observed_at = datetime.now(timezone.utc)
            ssl_object = writer.get_extra_info("ssl_object")
            if ssl_object is None:
                return TLSProbeResult(
                    address=address_text,
                    attempted_tls_version=version_name,
                    observed_at=observed_at,
                    handshake_succeeded=True,
                    connection_time_ms=connection_time_ms,
                    handshake_time_ms=handshake_time_ms,
                    failure_code="tls_session_unavailable",
                    certificate_verified=verify_certificate,
                )

            certificate_der = ssl_object.getpeercert(binary_form=True)
            certificate: dict[str, object] | None = None
            chain: dict[str, object] | None = None
            hostname_matches: bool | None = None
            failure_code = None
            if certificate_der:
                try:
                    certificate, hostname_matches = _certificate_details(
                        certificate_der, hostname, observed_at
                    )
                    chain = _certificate_chain_details(ssl_object, hostname, observed_at)
                except ValueError:
                    failure_code = "certificate_parse_failed"
            else:
                failure_code = "peer_certificate_unavailable"

            cipher = ssl_object.cipher()
            cipher_suite = (
                {
                    "name": cipher[0],
                    "protocol": cipher[1],
                    "secret_bits": cipher[2],
                }
                if cipher is not None
                else None
            )
            return TLSProbeResult(
                address=address_text,
                attempted_tls_version=version_name,
                observed_at=observed_at,
                handshake_succeeded=True,
                negotiated_tls_version=ssl_object.version(),
                cipher_suite=cipher_suite,
                connection_time_ms=connection_time_ms,
                handshake_time_ms=handshake_time_ms,
                failure_code=failure_code,
                certificate=certificate,
                certificate_chain=chain,
                certificate_hostname_matches=hostname_matches,
                certificate_verified=verify_certificate,
            )
        except OSError:
            return _failure(
                address_text,
                version_name,
                observed_at,
                "connection_failed",
                connection_time_ms=_elapsed_ms(connect_started),
            )
        finally:
            if writer is not None:
                writer.close()
            if sock is not None:
                sock.close()


def _client_context(version: ssl.TLSVersion, verify_certificate: bool) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.minimum_version = version
    context.maximum_version = version
    context.check_hostname = verify_certificate
    context.verify_mode = (
        ssl.CERT_REQUIRED if verify_certificate else ssl.CERT_NONE
    )
    return context


def _socket_address(
    address: IPAddress,
) -> tuple[str, int] | tuple[str, int, int, int]:
    if isinstance(address, ipaddress.IPv6Address):
        return str(address), 443, 0, 0
    return str(address), 443


def _elapsed_ms(started: float) -> float:
    return round((time.monotonic() - started) * 1000, 3)


def _failure(
    address: str,
    version_name: str,
    observed_at: datetime,
    failure_code: str,
    *,
    connection_time_ms: float | None = None,
    handshake_time_ms: float | None = None,
) -> TLSProbeResult:
    return TLSProbeResult(
        address=address,
        attempted_tls_version=version_name,
        observed_at=observed_at,
        handshake_succeeded=False,
        connection_time_ms=connection_time_ms,
        handshake_time_ms=handshake_time_ms,
        failure_code=failure_code,
        certificate_verified=False if failure_code == "certificate_verification_failed" else None,
    )


def _certificate_details(
    der_bytes: bytes, hostname: str, observed_at: datetime
) -> tuple[dict[str, object], bool]:
    certificate = x509.load_der_x509_certificate(der_bytes)
    public_key = certificate.public_key()
    algorithm = _public_key_algorithm(public_key)
    try:
        signature_hash = certificate.signature_hash_algorithm
    except UnsupportedAlgorithm:
        signature_hash = None

    all_dns_names: list[str] = []
    all_ip_names: list[str] = []
    dns_names: list[str] = []
    ip_names: list[str] = []
    try:
        subject_alt_names = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        all_dns_names = [
            name for name in subject_alt_names.get_values_for_type(x509.DNSName)
        ]
        all_ip_names = [
            str(name) for name in subject_alt_names.get_values_for_type(x509.IPAddress)
        ]
        dns_names = [name[:253] for name in all_dns_names[:MAX_CERTIFICATE_NAMES]]
        remaining_name_slots = max(0, MAX_CERTIFICATE_NAMES - len(dns_names))
        ip_names = [
            name[:64] for name in all_ip_names[:remaining_name_slots]
        ]
        names_truncated = (
            len(all_dns_names) + len(all_ip_names) > MAX_CERTIFICATE_NAMES
        )
    except x509.ExtensionNotFound:
        names_truncated = False

    try:
        key_usage_extension = certificate.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value
        key_usage = [
            usage
            for usage, present in (
                ("digital_signature", key_usage_extension.digital_signature),
                ("content_commitment", key_usage_extension.content_commitment),
                ("key_encipherment", key_usage_extension.key_encipherment),
                ("data_encipherment", key_usage_extension.data_encipherment),
                ("key_agreement", key_usage_extension.key_agreement),
                ("key_cert_sign", key_usage_extension.key_cert_sign),
                ("crl_sign", key_usage_extension.crl_sign),
            )
            if present
        ]
    except x509.ExtensionNotFound:
        key_usage = None

    hostname_matches = _certificate_matches_hostname(
        certificate, hostname, all_dns_names, all_ip_names
    )
    not_before = certificate.not_valid_before_utc
    not_after = certificate.not_valid_after_utc
    subject = certificate.subject.rfc4514_string()
    issuer = certificate.issuer.rfc4514_string()
    details: dict[str, object] = {
        "sha256_fingerprint": certificate.fingerprint(hashes.SHA256()).hex(),
        "subject": subject[:512],
        "subject_truncated": len(subject) > 512,
        "issuer": issuer[:512],
        "issuer_truncated": len(issuer) > 512,
        "serial_number_hex": format(certificate.serial_number, "x"),
        "not_valid_before": _iso_timestamp(not_before),
        "not_valid_after": _iso_timestamp(not_after),
        "valid_at_observation": not_before <= observed_at <= not_after,
        "public_key_algorithm": algorithm,
        "public_key_size_bits": getattr(public_key, "key_size", None),
        "signature_algorithm_oid": certificate.signature_algorithm_oid.dotted_string,
        "signature_hash_algorithm": (
            signature_hash.name if signature_hash is not None else None
        ),
        "subject_alt_names_dns": dns_names,
        "subject_alt_names_ip": ip_names,
        "subject_alt_names_truncated": names_truncated,
        "key_usage": key_usage,
    }
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        details["public_key_curve"] = public_key.curve.name[:128]
    return details, hostname_matches


def _public_key_algorithm(public_key: object) -> str:
    algorithms = (
        (rsa.RSAPublicKey, "RSA"),
        (ec.EllipticCurvePublicKey, "EC"),
        (dsa.DSAPublicKey, "DSA"),
        (ed25519.Ed25519PublicKey, "Ed25519"),
        (ed448.Ed448PublicKey, "Ed448"),
    )
    for key_type, name in algorithms:
        if isinstance(public_key, key_type):
            return name
    return type(public_key).__name__[:64]


def _certificate_matches_hostname(
    certificate: x509.Certificate,
    hostname: str,
    dns_names: list[str],
    ip_names: list[str],
) -> bool:
    try:
        target_ip = ipaddress.ip_address(hostname)
    except ValueError:
        target_ip = None

    try:
        san_extension = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
    except x509.ExtensionNotFound:
        san_extension = None

    if target_ip is not None:
        return str(target_ip) in ip_names
    if san_extension is not None:
        return any(_dns_pattern_matches(pattern, hostname) for pattern in dns_names)
    common_names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return any(
        _dns_pattern_matches(attribute.value, hostname)
        for attribute in common_names
    )


def _dns_pattern_matches(pattern: str, hostname: str) -> bool:
    candidate = pattern.lower().rstrip(".")
    target = hostname.lower().rstrip(".")
    if candidate.startswith("*."):
        suffix = candidate[2:]
        return (
            "*" not in suffix
            and target.endswith(f".{suffix}")
            and target.count(".") == suffix.count(".") + 1
        )
    if "*" in candidate:
        return False
    return candidate == target


def _certificate_chain_details(
    ssl_object: ssl.SSLObject, hostname: str, observed_at: datetime
) -> dict[str, object]:
    get_chain = getattr(ssl_object, "get_unverified_chain", None)
    if not callable(get_chain):
        return {
            "available": False,
            "reason": "runtime_chain_api_unavailable",
            "certificates": [],
        }

    try:
        peer_chain = get_chain()
        summaries: list[dict[str, object]] = []
        for peer_certificate in peer_chain[:MAX_CERTIFICATE_CHAIN_LENGTH]:
            pem = peer_certificate.public_bytes()
            if isinstance(pem, bytes):
                pem = pem.decode("ascii")
            der = ssl.PEM_cert_to_DER_cert(pem)
            details, _ = _certificate_details(der, hostname, observed_at)
            subject = str(details["subject"])
            issuer = str(details["issuer"])
            summaries.append(
                {
                    "sha256_fingerprint": details["sha256_fingerprint"],
                    "subject": subject[:96],
                    "subject_truncated": (
                        details["subject_truncated"] or len(subject) > 96
                    ),
                    "issuer": issuer[:96],
                    "issuer_truncated": (
                        details["issuer_truncated"] or len(issuer) > 96
                    ),
                    "not_valid_after": details["not_valid_after"],
                    "public_key_algorithm": details["public_key_algorithm"],
                    "public_key_size_bits": details["public_key_size_bits"],
                    "signature_algorithm_oid": details["signature_algorithm_oid"],
                    "key_usage": details["key_usage"],
                }
            )
        return {
            "available": True,
            "certificates": summaries,
            "truncated": len(peer_chain) > MAX_CERTIFICATE_CHAIN_LENGTH,
            "completeness": "peer_supplied_chain_only",
        }
    except (TypeError, UnicodeError, ValueError, ssl.SSLError):
        return {
            "available": False,
            "reason": "peer_chain_parse_failed",
            "certificates": [],
        }


def _iso_timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
