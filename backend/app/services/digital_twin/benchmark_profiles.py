from dataclasses import dataclass
from typing import Any


BENCHMARK_PROFILE_VERSION = "1.0"
BENCHMARK_LIBRARY_VERSIONS = {"cryptography": "50.0.2"}
PQC_LIBRARY_VERSIONS = {"pqcrypto": "1.0.0"}


@dataclass(frozen=True)
class BenchmarkOperation:
    key: str
    title: str


@dataclass(frozen=True)
class BenchmarkProfile:
    id: str
    name: str
    algorithm: str
    parameters: dict[str, Any]
    operations: tuple[BenchmarkOperation, ...]
    compatible_component_terms: tuple[str, ...]
    library_versions: dict[str, str] | None = None
    warmup_iterations: int = 2
    samples_per_repetition: int = 10
    repetitions: int = 3

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "version": BENCHMARK_PROFILE_VERSION,
            "name": self.name,
            "algorithm": self.algorithm,
            "parameters": dict(self.parameters),
            "operations": [
                {"key": operation.key, "title": operation.title}
                for operation in self.operations
            ],
            "library_versions": dict(
                self.library_versions or BENCHMARK_LIBRARY_VERSIONS
            ),
            "warmup_iterations": self.warmup_iterations,
            "samples_per_repetition": self.samples_per_repetition,
            "repetitions": self.repetitions,
        }


BENCHMARK_PROFILES: dict[str, BenchmarkProfile] = {
    "rsa-2048-v1": BenchmarkProfile(
        id="rsa-2048-v1",
        name="RSA-2048 key generation and signing",
        algorithm="RSA",
        parameters={"key_size_bits": 2048, "public_exponent": 65537, "hash": "SHA-256"},
        operations=(
            BenchmarkOperation("key_generation", "RSA key generation"),
            BenchmarkOperation("key_establishment", "RSA-OAEP key transport"),
            BenchmarkOperation("sign", "RSA PKCS#1 v1.5 signing"),
            BenchmarkOperation("verify", "RSA PKCS#1 v1.5 verification"),
        ),
        compatible_component_terms=("rsa",),
    ),
    "ecdsa-p256-v1": BenchmarkProfile(
        id="ecdsa-p256-v1",
        name="ECDSA P-256 signing and verification",
        algorithm="ECDSA",
        parameters={"curve": "secp256r1", "hash": "SHA-256"},
        operations=(
            BenchmarkOperation("sign", "ECDSA signing"),
            BenchmarkOperation("verify", "ECDSA verification"),
        ),
        compatible_component_terms=("ecdsa", "secp256r1", "prime256v1"),
    ),
    "ecdh-p256-v1": BenchmarkProfile(
        id="ecdh-p256-v1",
        name="ECDH P-256 key establishment",
        algorithm="ECDH",
        parameters={"curve": "secp256r1", "key_generation_included": True},
        operations=(
            BenchmarkOperation("key_generation", "ECDH key generation"),
            BenchmarkOperation("establish", "ECDH key establishment"),
        ),
        compatible_component_terms=("ecdh", "secp256r1", "prime256v1"),
    ),
    "aes-256-gcm-1k-v1": BenchmarkProfile(
        id="aes-256-gcm-1k-v1",
        name="AES-256-GCM 1 KiB encrypt and decrypt",
        algorithm="AES-256-GCM",
        parameters={
            "key_size_bits": 256,
            "nonce_bytes": 12,
            "payload_bytes": 1024,
            "tag_bytes": 16,
        },
        operations=(
            BenchmarkOperation("encrypt", "AES-256-GCM encryption"),
            BenchmarkOperation("decrypt", "AES-256-GCM decryption"),
        ),
        compatible_component_terms=("aes", "gcm"),
    ),
}

PQC_BENCHMARK_PROFILES: dict[str, BenchmarkProfile] = {
    **{
        f"ml-kem-{level}-v1": BenchmarkProfile(
            id=f"ml-kem-{level}-v1",
            name=f"ML-KEM-{level} key encapsulation",
            algorithm=f"ML-KEM-{level}",
            parameters={
                "parameter_set": f"ML-KEM-{level}",
                "standard": "FIPS 203",
            },
            operations=(
                BenchmarkOperation("key_generation", "ML-KEM key generation"),
                BenchmarkOperation("encapsulation", "ML-KEM encapsulation"),
                BenchmarkOperation("decapsulation", "ML-KEM decapsulation"),
            ),
            compatible_component_terms=("ml-kem", "mlkem"),
            library_versions=PQC_LIBRARY_VERSIONS,
        )
        for level in (512, 768, 1024)
    },
    **{
        f"ml-dsa-{level}-v1": BenchmarkProfile(
            id=f"ml-dsa-{level}-v1",
            name=f"ML-DSA-{level} digital signatures",
            algorithm=f"ML-DSA-{level}",
            parameters={
                "parameter_set": f"ML-DSA-{level}",
                "standard": "FIPS 204",
            },
            operations=(
                BenchmarkOperation("key_generation", "ML-DSA key generation"),
                BenchmarkOperation("sign", "ML-DSA signing"),
                BenchmarkOperation("verify", "ML-DSA verification"),
            ),
            compatible_component_terms=("ml-dsa", "mldsa"),
            library_versions=PQC_LIBRARY_VERSIONS,
        )
        for level in (44, 65, 87)
    },
}

ALL_BENCHMARK_PROFILES = {
    **BENCHMARK_PROFILES,
    **PQC_BENCHMARK_PROFILES,
}


def get_benchmark_profile(profile_id: str) -> BenchmarkProfile | None:
    return ALL_BENCHMARK_PROFILES.get(profile_id)


def component_matches_profile(
    profile: BenchmarkProfile,
    component_values: tuple[str | None, ...],
) -> bool:
    normalized_values = tuple(
        value.casefold()
        for value in component_values
        if value is not None and value.strip()
    )
    return any(
        term in value
        for term in profile.compatible_component_terms
        for value in normalized_values
    )
