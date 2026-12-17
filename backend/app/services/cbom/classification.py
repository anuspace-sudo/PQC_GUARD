import re
from dataclasses import dataclass
from typing import Literal

AlgorithmFamily = Literal[
    "public_key",
    "key_establishment",
    "signature",
    "symmetric_encryption",
    "hash",
    "unknown",
]

CryptographicRole = Literal[
    "key_establishment",
    "digital_signature",
    "symmetric_encryption",
    "cryptographic_hash",
    "certificate_public_key",
    "certificate_signature",
    "negotiated_cipher_suite",
]

_SIGNATURE_ALGORITHMS = {
    "1.2.840.113549.1.1.4": ("md5WithRSAEncryption", "RSA"),
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", "RSA"),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", "RSA"),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", "RSA"),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", "RSA"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", "RSA"),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", "ECDSA"),
    "1.2.840.10045.4.3.1": ("ecdsa-with-SHA224", "ECDSA"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "ECDSA"),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", "ECDSA"),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", "ECDSA"),
    "1.2.840.10040.4.3": ("dsa-with-SHA1", "DSA"),
    "2.16.840.1.101.3.4.3.1": ("dsa-with-SHA224", "DSA"),
    "2.16.840.1.101.3.4.3.2": ("dsa-with-SHA256", "DSA"),
    "2.16.840.1.101.3.4.3.3": ("dsa-with-SHA384", "DSA"),
    "2.16.840.1.101.3.4.3.4": ("dsa-with-SHA512", "DSA"),
    "1.3.101.112": ("Ed25519", "Ed25519"),
    "1.3.101.113": ("Ed448", "Ed448"),
}


@dataclass(frozen=True)
class ClassifiedAlgorithm:
    name: str
    algorithm: str | None
    algorithm_family: AlgorithmFamily
    cryptographic_role: CryptographicRole
    confidence: float
    public_key_algorithm: str | None = None
    key_size_bits: int | None = None
    signature_algorithm: str | None = None
    cipher_suite: str | None = None
    certificate_details: dict[str, object] | None = None


def classify_cipher_suite(
    cipher_suite: str, tls_version: str | None
) -> list[ClassifiedAlgorithm]:
    normalized = cipher_suite.upper().replace("_", "-")
    classified: list[ClassifiedAlgorithm] = []

    aes_match = re.search(r"(?:^|-)AES-?(128|192|256)(?:-|$)", normalized)
    if aes_match is not None:
        classified.append(
            ClassifiedAlgorithm(
                name=f"AES-{aes_match.group(1)}",
                algorithm="AES",
                algorithm_family="symmetric_encryption",
                cryptographic_role="symmetric_encryption",
                confidence=0.99,
                key_size_bits=int(aes_match.group(1)),
                cipher_suite=cipher_suite,
            )
        )
    elif "CHACHA20-POLY1305" in normalized:
        classified.append(
            ClassifiedAlgorithm(
                name="ChaCha20-Poly1305",
                algorithm="ChaCha20-Poly1305",
                algorithm_family="symmetric_encryption",
                cryptographic_role="symmetric_encryption",
                confidence=0.99,
                cipher_suite=cipher_suite,
            )
        )

    hash_match = re.search(r"(?:^|-)SHA-?(1|224|256|384|512)(?:-|$)", normalized)
    if hash_match is not None:
        digest = f"SHA-{hash_match.group(1)}"
        classified.append(
            ClassifiedAlgorithm(
                name=digest,
                algorithm=digest,
                algorithm_family="hash",
                cryptographic_role="cryptographic_hash",
                confidence=0.98,
                cipher_suite=cipher_suite,
            )
        )
    elif re.search(r"(?:^|-)MD5(?:-|$)", normalized):
        classified.append(
            ClassifiedAlgorithm(
                name="MD5",
                algorithm="MD5",
                algorithm_family="hash",
                cryptographic_role="cryptographic_hash",
                confidence=0.98,
                cipher_suite=cipher_suite,
            )
        )

    key_exchange = _key_exchange_algorithm(normalized, tls_version)
    if key_exchange is not None:
        classified.append(key_exchange)

    signature = _cipher_signature_algorithm(normalized)
    if signature is not None:
        classified.append(signature)
    return classified


def classify_certificate(certificate: dict[str, object]) -> list[ClassifiedAlgorithm]:
    algorithm_value = certificate.get("public_key_algorithm")
    key_size_value = certificate.get("public_key_size_bits")
    public_key_algorithm = (
        algorithm_value.upper() if isinstance(algorithm_value, str) else None
    )
    key_size = key_size_value if isinstance(key_size_value, int) else None
    raw_usage = certificate.get("key_usage")
    key_usage = (
        {usage for usage in raw_usage if isinstance(usage, str)}
        if isinstance(raw_usage, list)
        else set()
    )
    components: list[ClassifiedAlgorithm] = []

    role_algorithms: list[tuple[str, AlgorithmFamily, CryptographicRole]]
    if public_key_algorithm == "RSA":
        role_algorithms = []
        if "digital_signature" in key_usage:
            role_algorithms.append(("RSA", "signature", "digital_signature"))
        if "key_encipherment" in key_usage:
            role_algorithms.append(
                ("RSA", "key_establishment", "key_establishment")
            )
    elif public_key_algorithm in {"EC", "ECDSA"}:
        role_algorithms = []
        if "digital_signature" in key_usage:
            role_algorithms.append(("ECDSA", "signature", "digital_signature"))
        if "key_agreement" in key_usage:
            role_algorithms.append(("ECDH", "key_establishment", "key_establishment"))
    elif public_key_algorithm in {"DSA", "ED25519", "ED448"}:
        role_algorithms = []
        if "digital_signature" in key_usage:
            role_algorithms.append(
                (
                    public_key_algorithm,
                    "signature",
                    "digital_signature",
                )
            )
    else:
        role_algorithms = []

    if not role_algorithms:
        components.append(
            ClassifiedAlgorithm(
                name=(
                    f"{public_key_algorithm} certificate public key"
                    if public_key_algorithm
                    else "Certificate public key"
                ),
                algorithm=public_key_algorithm,
                algorithm_family=(
                    "public_key" if public_key_algorithm else "unknown"
                ),
                cryptographic_role="certificate_public_key",
                confidence=0.99 if public_key_algorithm else 0.6,
                public_key_algorithm=public_key_algorithm,
                key_size_bits=key_size,
                certificate_details=certificate,
            )
        )
    else:
        for algorithm, family, role in role_algorithms:
            components.append(
                ClassifiedAlgorithm(
                    name=f"{algorithm} certificate key",
                    algorithm=algorithm,
                    algorithm_family=family,
                    cryptographic_role=role,
                    confidence=0.95,
                    public_key_algorithm=public_key_algorithm,
                    key_size_bits=key_size,
                    certificate_details=certificate,
                )
            )

    signature_oid = certificate.get("signature_algorithm_oid")
    signature_info = (
        _SIGNATURE_ALGORITHMS.get(signature_oid)
        if isinstance(signature_oid, str)
        else None
    )
    if signature_info is not None:
        signature_name, signature_algorithm = signature_info
        components.append(
            ClassifiedAlgorithm(
                name=signature_name,
                algorithm=signature_algorithm,
                algorithm_family="signature",
                cryptographic_role="certificate_signature",
                confidence=0.99,
                public_key_algorithm=public_key_algorithm,
                signature_algorithm=signature_name,
                certificate_details=certificate,
            )
        )
    elif isinstance(signature_oid, str):
        components.append(
            ClassifiedAlgorithm(
                name=f"Certificate signature OID {signature_oid}",
                algorithm=None,
                algorithm_family="unknown",
                cryptographic_role="certificate_signature",
                confidence=0.99,
                public_key_algorithm=public_key_algorithm,
                signature_algorithm=signature_oid,
                certificate_details=certificate,
            )
        )
    return components


def _key_exchange_algorithm(
    cipher_suite: str, tls_version: str | None
) -> ClassifiedAlgorithm | None:
    if "ECDHE" in cipher_suite:
        return ClassifiedAlgorithm(
            name="ECDHE",
            algorithm="ECDHE",
            algorithm_family="key_establishment",
            cryptographic_role="key_establishment",
            confidence=0.9,
            public_key_algorithm="EC",
            cipher_suite=cipher_suite,
        )
    if "ECDH" in cipher_suite:
        return ClassifiedAlgorithm(
            name="ECDH",
            algorithm="ECDH",
            algorithm_family="key_establishment",
            cryptographic_role="key_establishment",
            confidence=0.9,
            public_key_algorithm="EC",
            cipher_suite=cipher_suite,
        )
    if re.search(r"(?:^|-)DHE(?:-|$)", cipher_suite):
        return ClassifiedAlgorithm(
            name="Finite-field DH",
            algorithm="DH",
            algorithm_family="key_establishment",
            cryptographic_role="key_establishment",
            confidence=0.9,
            public_key_algorithm="DH",
            cipher_suite=cipher_suite,
        )
    if (
        tls_version == "TLSv1.2"
        and (
            cipher_suite.startswith("TLS-RSA-WITH-")
            or "RSA-KEY-EXCHANGE" in cipher_suite
        )
    ):
        return ClassifiedAlgorithm(
            name="RSA key transport",
            algorithm="RSA",
            algorithm_family="key_establishment",
            cryptographic_role="key_establishment",
            confidence=0.9,
            public_key_algorithm="RSA",
            cipher_suite=cipher_suite,
        )
    return None


def _cipher_signature_algorithm(cipher_suite: str) -> ClassifiedAlgorithm | None:
    if re.search(r"(?:^|-)ECDSA(?:-|$)", cipher_suite):
        return ClassifiedAlgorithm(
            name="ECDSA",
            algorithm="ECDSA",
            algorithm_family="signature",
            cryptographic_role="digital_signature",
            confidence=0.9,
            public_key_algorithm="EC",
            cipher_suite=cipher_suite,
        )
    has_key_exchange = any(
        marker in cipher_suite for marker in ("ECDHE", "ECDH", "DHE")
    )
    if has_key_exchange and re.search(r"(?:^|-)RSA(?:-|$)", cipher_suite):
        return ClassifiedAlgorithm(
            name="RSA handshake signature",
            algorithm="RSA",
            algorithm_family="signature",
            cryptographic_role="digital_signature",
            confidence=0.9,
            public_key_algorithm="RSA",
            cipher_suite=cipher_suite,
        )
    return None
