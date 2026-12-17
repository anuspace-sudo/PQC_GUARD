import ipaddress
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.models.assessment import AssessmentObservation
from app.services.scanning.dns import (
    DNSAnswerLimitError,
    DNSResolutionError,
    NonPublicDNSAddressError,
    PublicDNSResolver,
    canonicalize_hostname,
    validate_public_address,
)
from app.services.scanning.observations import build_tls_observations
from app.services.scanning.tls import (
    TLSProbeResult,
    _certificate_chain_details,
    _certificate_details,
)


class _Answer:
    def __init__(self, addresses: list[str] | None = None) -> None:
        self.rrset = object() if addresses is not None else None
        self._addresses = addresses or []

    def __iter__(self):
        return iter(SimpleNamespace(address=value) for value in self._addresses)

    def __len__(self) -> int:
        return len(self._addresses)


class _Resolver:
    def __init__(self, answers: dict[str, _Answer | Exception]) -> None:
        self.nameservers = ["192.0.2.53", "192.0.2.54"]
        self.retry_servfail = True
        self.answers = answers
        self.queries: list[tuple[str, str, dict[str, object]]] = []

    async def resolve(self, hostname: str, record_type: str, **kwargs):
        self.queries.append((hostname, record_type, kwargs))
        answer = self.answers[record_type]
        if isinstance(answer, Exception):
            raise answer
        return answer


def _certificate(
    hostname: str = "scan.example.org",
    *,
    expired: bool = False,
    include_key_usage: bool = False,
) -> tuple[bytes, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    not_before = now - timedelta(days=30 if expired else 1)
    not_after = now - timedelta(days=1) if expired else now + timedelta(days=30)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(hostname)]),
            critical=False,
        )
    )
    if include_key_usage:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
    certificate = builder.sign(private_key, hashes.SHA256())
    der = certificate.public_bytes(serialization.Encoding.DER)
    pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return der, pem


def test_public_address_validation_handles_ipv4_ipv6_and_mapped_ipv6() -> None:
    assert validate_public_address("8.8.8.8") == ipaddress.ip_address("8.8.8.8")
    assert validate_public_address("2001:4860:4860::8888") == ipaddress.ip_address(
        "2001:4860:4860::8888"
    )
    assert validate_public_address("::ffff:8.8.8.8") == ipaddress.ip_address(
        "8.8.8.8"
    )


@pytest.mark.parametrize(
    "address",
    (
        "10.0.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "192.0.0.9",
        "198.18.0.1",
        "192.0.2.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
    ),
)
def test_non_public_and_special_use_addresses_are_rejected(address: str) -> None:
    with pytest.raises(NonPublicDNSAddressError):
        validate_public_address(address)


def test_hostname_is_canonicalized_and_ip_literals_are_rejected() -> None:
    assert canonicalize_hostname("ExAmPlE.org") == "example.org"
    with pytest.raises(ValueError):
        canonicalize_hostname("127.0.0.1")
    with pytest.raises(ValueError):
        canonicalize_hostname("internal host")


@pytest.mark.asyncio
async def test_dns_resolution_rejects_mixed_public_and_private_answers() -> None:
    resolver = _Resolver(
        {
            "A": _Answer(["8.8.8.8", "10.0.0.8"]),
            "AAAA": _Answer(),
        }
    )

    with pytest.raises(NonPublicDNSAddressError):
        await PublicDNSResolver(resolver).resolve("example.org")
    assert [query[1] for query in resolver.queries] == ["A", "AAAA"]


@pytest.mark.asyncio
async def test_private_ipv6_answer_rejects_public_ipv4_answer() -> None:
    resolver = _Resolver(
        {
            "A": _Answer(["8.8.8.8"]),
            "AAAA": _Answer(["fc00::1"]),
        }
    )

    with pytest.raises(NonPublicDNSAddressError):
        await PublicDNSResolver(resolver).resolve("example.org")
    assert [query[1] for query in resolver.queries] == ["A", "AAAA"]


@pytest.mark.asyncio
async def test_dns_resolution_checks_both_families_and_limits_answers() -> None:
    resolver = _Resolver(
        {
            "A": _Answer(["8.8.8.8"]),
            "AAAA": _Answer(["2001:4860:4860::8888"]),
        }
    )
    result = await PublicDNSResolver(resolver).resolve("example.org")

    assert result == (
        ipaddress.ip_address("8.8.8.8"),
        ipaddress.ip_address("2001:4860:4860::8888"),
    )
    assert [query[1] for query in resolver.queries] == ["A", "AAAA"]
    assert resolver.nameservers == ["192.0.2.53"]
    assert all(query[2]["search"] is False for query in resolver.queries)

    excessive_resolver = _Resolver(
        {
            "A": _Answer([f"8.8.8.{address}" for address in range(1, 10)]),
            "AAAA": _Answer(),
        }
    )
    with pytest.raises(DNSAnswerLimitError):
        await PublicDNSResolver(excessive_resolver).resolve("example.org")


@pytest.mark.asyncio
async def test_dns_failure_is_not_treated_as_an_empty_public_answer() -> None:
    resolver = _Resolver(
        {
            "A": TimeoutError("resolver timed out"),
            "AAAA": _Answer(),
        }
    )
    with pytest.raises(DNSResolutionError):
        await PublicDNSResolver(resolver).resolve("example.org")


def test_certificate_parser_extracts_verifiable_details() -> None:
    der, _ = _certificate()
    observed_at = datetime.now(timezone.utc)
    details, hostname_matches = _certificate_details(
        der, "scan.example.org", observed_at
    )

    assert hostname_matches is True
    assert details["public_key_algorithm"] == "RSA"
    assert details["public_key_size_bits"] == 2048
    assert details["signature_hash_algorithm"] == "sha256"
    assert details["valid_at_observation"] is True
    assert details["subject_alt_names_dns"] == ["scan.example.org"]
    assert len(str(details["sha256_fingerprint"])) == 64


def test_certificate_parser_reports_expiration_without_inference() -> None:
    der, _ = _certificate(expired=True)
    details, hostname_matches = _certificate_details(
        der, "scan.example.org", datetime.now(timezone.utc)
    )

    assert hostname_matches is True
    assert details["valid_at_observation"] is False
    not_valid_after = datetime.fromisoformat(
        str(details["not_valid_after"]).replace("Z", "+00:00")
    )
    assert not_valid_after < datetime.now(timezone.utc)


def test_certificate_parser_records_key_usage_flags() -> None:
    der, _ = _certificate(include_key_usage=True)

    details, _ = _certificate_details(
        der, "scan.example.org", datetime.now(timezone.utc)
    )

    assert details["key_usage"] == ["digital_signature", "key_encipherment"]


def test_certificate_chain_reports_only_peer_supplied_certificates() -> None:
    _, pem = _certificate()

    class PeerCertificate:
        def public_bytes(self) -> str:
            return pem

    class TLSObject:
        def get_unverified_chain(self) -> list[PeerCertificate]:
            return [PeerCertificate()]

    chain = _certificate_chain_details(
        TLSObject(), "scan.example.org", datetime.now(timezone.utc)
    )

    assert chain["available"] is True
    assert chain["completeness"] == "peer_supplied_chain_only"
    assert len(chain["certificates"]) == 1


def test_certificate_hostname_matching_respects_san_and_wildcard_depth() -> None:
    der, _ = _certificate("*.example.org")
    observed_at = datetime.now(timezone.utc)
    _, matches_one_label = _certificate_details(der, "tls.example.org", observed_at)
    _, matches_nested_label = _certificate_details(
        der, "tls.eu.example.org", observed_at
    )
    _, matches_wrong_host = _certificate_details(der, "other.test", observed_at)

    assert matches_one_label is True
    assert matches_nested_label is False
    assert matches_wrong_host is False


def test_observation_builder_keeps_handshake_and_cipher_as_observations() -> None:
    assessment_id = uuid4()
    probe = TLSProbeResult(
        address="8.8.8.8",
        attempted_tls_version="TLSv1.3",
        observed_at=datetime.now(timezone.utc),
        handshake_succeeded=True,
        negotiated_tls_version="TLSv1.3",
        cipher_suite={
            "name": "TLS_AES_128_GCM_SHA256",
            "protocol": "TLSv1.3",
            "secret_bits": 128,
        },
        connection_time_ms=12.5,
        handshake_time_ms=33.75,
        certificate_verified=True,
        certificate_hostname_matches=True,
    )

    observations = build_tls_observations(
        assessment_id, "example.org", (probe,)
    )

    assert [item.observation_type for item in observations] == [
        "tls_handshake",
        "tls_cipher_suite",
    ]
    assert all(isinstance(item, AssessmentObservation) for item in observations)
    handshake = observations[0]
    assert handshake.assessment_id == assessment_id
    assert handshake.evidence["handshake_succeeded"] is True
    assert handshake.evidence["negotiated_tls_version"] == "TLSv1.3"
    assert observations[1].evidence["cipher_suite"]["name"] == (
        "TLS_AES_128_GCM_SHA256"
    )
    assert observations[1].evidence["inventory_complete"] is False
    assert observations[0].evidence["scanner"]["version"] == "2"
