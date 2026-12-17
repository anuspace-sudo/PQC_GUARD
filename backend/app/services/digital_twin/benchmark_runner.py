import json
import os
import platform
import socket
import ssl
import statistics
import sys
import time
from importlib.metadata import version
from typing import Callable

try:
    import resource
except ImportError:
    resource = None

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from pqcrypto.kem import ml_kem_512, ml_kem_768, ml_kem_1024
from pqcrypto.sign import ml_dsa_44, ml_dsa_65, ml_dsa_87

try:
    from app.services.digital_twin.benchmark_profiles import (
        ALL_BENCHMARK_PROFILES,
        BENCHMARK_PROFILE_VERSION,
        BenchmarkProfile,
    )
except ModuleNotFoundError:
    from benchmark_profiles import (
        ALL_BENCHMARK_PROFILES,
        BENCHMARK_PROFILE_VERSION,
        BenchmarkProfile,
    )

MAX_OUTPUT_BYTES = 16_384
_MESSAGE = b"PQC Guard controlled cryptographic benchmark v1"


def _percentile(samples: list[float], percentile: float) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    index = max(
        0,
        min(len(ordered) - 1, int((len(ordered) * percentile) + 0.999999) - 1),
    )
    return ordered[index]


def _runtime_information() -> dict[str, object]:
    try:
        if resource is None:
            raise AttributeError
        peak_memory_bytes: int | None = int(
            resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
        )
    except (AttributeError, OSError, ValueError):
        peak_memory_bytes = None

    cgroup: dict[str, str] = {}
    for name in ("cpu.max", "memory.max", "pids.max"):
        try:
            cgroup[name] = open(
                f"/sys/fs/cgroup/{name}", encoding="ascii"
            ).read().strip()
        except OSError:
            cgroup[name] = "unavailable"

    try:
        from cryptography.hazmat.backends.openssl.backend import backend

        cryptography_openssl = backend.openssl_version_text()
    except (ImportError, AttributeError):
        cryptography_openssl = "unavailable"

    return {
        "python_version": platform.python_version(),
        "cryptography_version": version("cryptography"),
        "pqcrypto_version": version("pqcrypto"),
        "cryptography_openssl_version": cryptography_openssl,
        "python_ssl_openssl_version": ssl.OPENSSL_VERSION,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "effective_uid": os.geteuid() if hasattr(os, "geteuid") else None,
        "network_interfaces": [name for _, name in socket.if_nameindex()],
        "root_filesystem_writable": os.access("/", os.W_OK),
        "cgroup_limits": cgroup,
        "process_peak_memory_bytes": peak_memory_bytes,
        "peak_memory_method": "resource.getrusage(RUSAGE_SELF).ru_maxrss",
    }


def _ec_curve(name: str) -> ec.EllipticCurve:
    if name != "secp256r1":
        raise ValueError("Unsupported benchmark curve")
    return ec.SECP256R1()


def _workload(
    profile: BenchmarkProfile,
    operation_key: str,
) -> tuple[Callable[[int], object], Callable[[object], bool]]:
    parameters = profile.parameters
    kem_modules = {
        "ml-kem-512-v1": ml_kem_512,
        "ml-kem-768-v1": ml_kem_768,
        "ml-kem-1024-v1": ml_kem_1024,
    }
    dsa_modules = {
        "ml-dsa-44-v1": ml_dsa_44,
        "ml-dsa-65-v1": ml_dsa_65,
        "ml-dsa-87-v1": ml_dsa_87,
    }
    if profile.id in kem_modules:
        module = kem_modules[profile.id]
        if operation_key == "key_generation":
            def generate_kem_keys(_: int) -> object:
                return module.keygen()

            return generate_kem_keys, lambda value: (
                isinstance(value, tuple)
                and len(value) == 2
                and len(value[0]) == module.PUBLIC_KEY_SIZE
                and len(value[1]) == module.SECRET_KEY_SIZE
            )
        public_key, secret_key = module.keygen()
        if operation_key == "encapsulation":
            def encapsulate(_: int) -> object:
                return module.encaps(public_key)

            def validate_encapsulation(value: object) -> bool:
                ciphertext, shared_secret = value
                return module.decaps(secret_key, ciphertext) == shared_secret

            return encapsulate, validate_encapsulation
        if operation_key == "decapsulation":
            ciphertext, expected_secret = module.encaps(public_key)

            def decapsulate(_: int) -> object:
                return module.decaps(secret_key, ciphertext)

            return decapsulate, lambda value: value == expected_secret

    if profile.id in dsa_modules:
        module = dsa_modules[profile.id]
        if operation_key == "key_generation":
            def generate_dsa_keys(_: int) -> object:
                return module.keygen()

            return generate_dsa_keys, lambda value: (
                isinstance(value, tuple)
                and len(value) == 2
                and len(value[0]) == module.PUBLIC_KEY_SIZE
                and len(value[1]) == module.SECRET_KEY_SIZE
            )
        public_key, secret_key = module.keygen()
        if operation_key == "sign":
            def sign_dsa(_: int) -> object:
                return module.sign(secret_key, _MESSAGE)

            def validate_dsa_signature(value: object) -> bool:
                return module.verify(public_key, _MESSAGE, value) is None

            return sign_dsa, validate_dsa_signature
        if operation_key == "verify":
            signature = module.sign(secret_key, _MESSAGE)

            def verify_dsa(_: int) -> object:
                module.verify(public_key, _MESSAGE, signature)
                return signature

            return verify_dsa, lambda value: value == signature

    if profile.id == "rsa-2048-v1":
        if operation_key == "key_generation":
            def generate(_: int) -> object:
                return rsa.generate_private_key(
                    public_exponent=int(parameters["public_exponent"]),
                    key_size=int(parameters["key_size_bits"]),
                )

            def validate_key(value: object) -> bool:
                return getattr(value, "key_size", None) == int(
                    parameters["key_size_bits"]
                )

            return generate, validate_key
        if operation_key == "key_establishment":
            private_key = rsa.generate_private_key(
                public_exponent=int(parameters["public_exponent"]),
                key_size=int(parameters["key_size_bits"]),
            )
            public_key = private_key.public_key()
            oaep = padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            )

            def establish_rsa(_: int) -> object:
                secret = os.urandom(32)
                ciphertext = public_key.encrypt(secret, oaep)
                return secret, ciphertext, private_key.decrypt(ciphertext, oaep), private_key

            return establish_rsa, lambda value: value[0] == value[2]
        if operation_key == "sign":
            private_key = rsa.generate_private_key(
                public_exponent=int(parameters["public_exponent"]),
                key_size=int(parameters["key_size_bits"]),
            )

            def sign(_: int) -> object:
                return (
                    private_key.sign(
                        _MESSAGE, padding.PKCS1v15(), hashes.SHA256()
                    ),
                    private_key,
                )

            def validate_signature(value: object) -> bool:
                private_key.public_key().verify(
                    value[0], _MESSAGE, padding.PKCS1v15(), hashes.SHA256()
                )
                return True

            return sign, validate_signature
        if operation_key == "verify":
            private_key = rsa.generate_private_key(
                public_exponent=int(parameters["public_exponent"]),
                key_size=int(parameters["key_size_bits"]),
            )
            signature = private_key.sign(
                _MESSAGE, padding.PKCS1v15(), hashes.SHA256()
            )

            def verify_rsa(_: int) -> object:
                private_key.public_key().verify(
                    signature, _MESSAGE, padding.PKCS1v15(), hashes.SHA256()
                )
                return signature, private_key

            return verify_rsa, lambda value: value[0] == signature

    if profile.id == "ecdsa-p256-v1":
        private_key = ec.generate_private_key(_ec_curve(str(parameters["curve"])))
        if operation_key == "sign":
            def sign_ecdsa(_: int) -> object:
                return (
                    private_key.sign(_MESSAGE, ec.ECDSA(hashes.SHA256())),
                    private_key,
                )

            def validate_signature(value: object) -> bool:
                private_key.public_key().verify(
                    value[0], _MESSAGE, ec.ECDSA(hashes.SHA256())
                )
                return True

            return sign_ecdsa, validate_signature
        if operation_key == "verify":
            signature = private_key.sign(_MESSAGE, ec.ECDSA(hashes.SHA256()))

            def verify_ecdsa(_: int) -> object:
                private_key.public_key().verify(signature, _MESSAGE, ec.ECDSA(hashes.SHA256()))
                return signature, private_key

            return verify_ecdsa, lambda value: value[0] == signature

    if profile.id == "ecdh-p256-v1" and operation_key == "establish":
        curve = _ec_curve(str(parameters["curve"]))

        def establish(_: int) -> object:
            first = ec.generate_private_key(curve)
            second = ec.generate_private_key(curve)
            return (
                first.exchange(ec.ECDH(), second.public_key()),
                second.exchange(ec.ECDH(), first.public_key()),
                len(
                    first.public_key().public_bytes(
                        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
                    )
                ),
                len(
                    first.private_bytes(
                        Encoding.DER,
                        PrivateFormat.PKCS8,
                        NoEncryption(),
                    )
                ),
            )

        return establish, lambda value: value[0] == value[1]

    if profile.id == "ecdh-p256-v1" and operation_key == "key_generation":
        def generate_ecdh_key(_: int) -> object:
            return ec.generate_private_key(_ec_curve(str(parameters["curve"])))

        return generate_ecdh_key, lambda value: value.key_size == 256

    if profile.id == "aes-256-gcm-1k-v1":
        key = AESGCM.generate_key(bit_length=int(parameters["key_size_bits"]))
        aes = AESGCM(key)
        payload = bytes(
            index % 251 for index in range(int(parameters["payload_bytes"]))
        )
        if operation_key == "encrypt":
            def encrypt(index: int) -> object:
                nonce = index.to_bytes(int(parameters["nonce_bytes"]), "big")
                return nonce, aes.encrypt(nonce, payload, None)

            def validate_ciphertext(value: object) -> bool:
                nonce, ciphertext = value
                return aes.decrypt(nonce, ciphertext, None) == payload

            return encrypt, validate_ciphertext
        if operation_key == "decrypt":
            operation_count = (
                profile.warmup_iterations
                + profile.samples_per_repetition * profile.repetitions
            )
            fixtures = {
                index: (
                    index.to_bytes(int(parameters["nonce_bytes"]), "big"),
                    aes.encrypt(
                        index.to_bytes(int(parameters["nonce_bytes"]), "big"),
                        payload,
                        None,
                    ),
                )
                for index in range(operation_count)
            }

            def decrypt(index: int) -> object:
                nonce, ciphertext = fixtures[index]
                return aes.decrypt(nonce, ciphertext, None)

            return decrypt, lambda value: value == payload

    raise ValueError("Unsupported benchmark operation")


def run_operation(profile_id: str, operation_key: str) -> dict[str, object]:
    profile = ALL_BENCHMARK_PROFILES.get(profile_id)
    if profile is None or operation_key not in {
        operation.key for operation in profile.operations
    }:
        raise ValueError("Unsupported benchmark profile or operation")

    operation, validate = _workload(profile, operation_key)
    warmups = profile.warmup_iterations
    sample_count = profile.samples_per_repetition * profile.repetitions
    operation_index = 0

    for _ in range(warmups):
        value = operation(operation_index)
        if not validate(value):
            raise RuntimeError("Benchmark correctness check failed")
        operation_index += 1

    latencies_ms: list[float] = []
    successful = 0
    failed = 0
    failure_types: set[str] = set()
    last_value: object | None = None
    wall_start = time.perf_counter()
    cpu_seconds = 0.0
    operation_wall_seconds = 0.0
    for _ in range(sample_count):
        cpu_started = time.process_time()
        started = time.perf_counter_ns()
        try:
            value = operation(operation_index)
            elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
            cpu_seconds += time.process_time() - cpu_started
            operation_wall_seconds += elapsed_ms / 1000
            if not validate(value):
                failed += 1
                failure_types.add("CorrectnessCheckFailed")
            else:
                successful += 1
                latencies_ms.append(elapsed_ms)
                last_value = value
        except Exception as error:
            cpu_seconds += time.process_time() - cpu_started
            operation_wall_seconds += (
                time.perf_counter_ns() - started
            ) / 1_000_000_000
            failed += 1
            failure_types.add(type(error).__name__)
        operation_index += 1
    wall_seconds = time.perf_counter() - wall_start

    average = statistics.fmean(latencies_ms) if latencies_ms else None
    median = statistics.median(latencies_ms) if latencies_ms else None
    p95 = _percentile(latencies_ms, 0.95)
    latency_total_seconds = sum(latencies_ms) / 1000
    result: dict[str, object] = {
        "operation_key": operation_key,
        "algorithm": profile.algorithm,
        "parameters": dict(profile.parameters),
        "average_latency_ms": average,
        "median_latency_ms": median,
        "p95_latency_ms": p95,
        "operations_per_second": (
            successful / latency_total_seconds if latency_total_seconds > 0 else None
        ),
        "cpu_usage_percent": (
            cpu_seconds / operation_wall_seconds * 100
            if operation_wall_seconds > 0
            else None
        ),
        "successful_operations": successful,
        "failed_operations": failed,
        "failure_codes": sorted(failure_types),
        "error_rate": failed / (successful + failed) if successful + failed else 1.0,
        "sample_count": sample_count,
        "measurement_wall_seconds": wall_seconds,
        "cpu_time_seconds": cpu_seconds,
        "unavailable_metrics": [],
    }
    runtime = _runtime_information()
    result.update(_measurement_size_metadata(profile, operation_key, last_value))
    peak_memory = runtime["process_peak_memory_bytes"]
    if peak_memory is None:
        result["unavailable_metrics"] = ["peak_memory_bytes"]
    result["peak_memory_bytes"] = peak_memory
    return {
        "profile_id": profile.id,
        "profile_version": BENCHMARK_PROFILE_VERSION,
        "operation_key": operation_key,
        "metrics": result,
        "environment": runtime,
    }


def _measurement_size_metadata(
    profile: BenchmarkProfile,
    operation_key: str,
    value: object | None,
) -> dict[str, int | None]:
    sizes: dict[str, int | None] = {
        "public_key_size_bytes": None,
        "private_key_size_bytes": None,
        "ciphertext_size_bytes": None,
        "signature_size_bytes": None,
    }
    if value is None:
        return sizes

    kem_modules = {
        "ml-kem-512-v1": ml_kem_512,
        "ml-kem-768-v1": ml_kem_768,
        "ml-kem-1024-v1": ml_kem_1024,
    }
    dsa_modules = {
        "ml-dsa-44-v1": ml_dsa_44,
        "ml-dsa-65-v1": ml_dsa_65,
        "ml-dsa-87-v1": ml_dsa_87,
    }
    if profile.id in kem_modules:
        module = kem_modules[profile.id]
        sizes["public_key_size_bytes"] = module.PUBLIC_KEY_SIZE
        sizes["private_key_size_bytes"] = module.SECRET_KEY_SIZE
        if operation_key == "key_generation":
            sizes["public_key_size_bytes"] = len(value[0])
            sizes["private_key_size_bytes"] = len(value[1])
        elif operation_key == "encapsulation":
            sizes["ciphertext_size_bytes"] = len(value[0])
        elif operation_key == "decapsulation":
            sizes["ciphertext_size_bytes"] = module.CIPHERTEXT_SIZE
    elif profile.id in dsa_modules:
        module = dsa_modules[profile.id]
        sizes["public_key_size_bytes"] = module.PUBLIC_KEY_SIZE
        sizes["private_key_size_bytes"] = module.SECRET_KEY_SIZE
        if operation_key == "key_generation":
            sizes["public_key_size_bytes"] = len(value[0])
            sizes["private_key_size_bytes"] = len(value[1])
        elif operation_key in {"sign", "verify"}:
            signature = value[0] if isinstance(value, tuple) else value
            sizes["signature_size_bytes"] = len(signature)
    elif profile.id == "rsa-2048-v1":
        if operation_key == "key_generation":
            private_key = value
        elif operation_key == "key_establishment":
            _, ciphertext, _, private_key = value
            sizes["ciphertext_size_bytes"] = len(ciphertext)
        else:
            signature, private_key = value
            if operation_key in {"sign", "verify"}:
                sizes["signature_size_bytes"] = len(signature)
        sizes["public_key_size_bytes"] = len(
            private_key.public_key().public_bytes(
                Encoding.DER, PublicFormat.SubjectPublicKeyInfo
            )
        )
        sizes["private_key_size_bytes"] = len(
            private_key.private_bytes(
                Encoding.DER, PrivateFormat.PKCS8, NoEncryption()
            )
        )
    elif profile.id == "ecdsa-p256-v1":
        if operation_key == "key_generation":
            private_key = value
        else:
            signature, private_key = value
            sizes["signature_size_bytes"] = len(signature)
        sizes["public_key_size_bytes"] = len(
            private_key.public_key().public_bytes(
                Encoding.DER, PublicFormat.SubjectPublicKeyInfo
            )
        )
        sizes["private_key_size_bytes"] = len(
            private_key.private_bytes(
                Encoding.DER, PrivateFormat.PKCS8, NoEncryption()
            )
        )
    elif profile.id == "ecdh-p256-v1":
        if operation_key == "key_generation":
            private_key = value
            sizes["public_key_size_bytes"] = len(
                private_key.public_key().public_bytes(
                    Encoding.DER, PublicFormat.SubjectPublicKeyInfo
                )
            )
            sizes["private_key_size_bytes"] = len(
                private_key.private_bytes(
                    Encoding.DER, PrivateFormat.PKCS8, NoEncryption()
                )
            )
        else:
            sizes["public_key_size_bytes"] = value[2]
            sizes["private_key_size_bytes"] = value[3]
    return sizes


def main() -> int:
    if len(sys.argv) != 3:
        print(json.dumps({"error_code": "invalid_runner_arguments"}))
        return 2
    try:
        result = run_operation(sys.argv[1], sys.argv[2])
        output = json.dumps(result, separators=(",", ":"), allow_nan=False)
        if len(output.encode("utf-8")) > MAX_OUTPUT_BYTES:
            print(json.dumps({"error_code": "output_limit_exceeded"}))
            return 2
        print(output)
        return 0
    except Exception:
        print(json.dumps({"error_code": "benchmark_operation_failed"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
