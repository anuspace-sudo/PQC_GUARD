from decimal import Decimal
from types import SimpleNamespace
from uuid import UUID
from uuid import uuid4

import pytest
from pydantic import ValidationError
from pqcrypto.kem import ml_kem_512, ml_kem_768, ml_kem_1024
from pqcrypto.sign import ml_dsa_44, ml_dsa_65, ml_dsa_87

from app.schemas.digital_twin import BenchmarkExecutionCreateRequest
from app.services.digital_twin.benchmark_profiles import (
    BENCHMARK_PROFILES,
    PQC_BENCHMARK_PROFILES,
    component_matches_profile,
)
from app.services.digital_twin.benchmark_runner import (
    _measurement_size_metadata,
    run_operation,
)
from app.services.digital_twin.pqc_simulation_service import (
    _combine_kem_metrics,
    _comparison,
    _percent_difference,
    _recommendations_for_component,
)
from app.workers.digital_twin_benchmark_supervisor import (
    BenchmarkRunnerError,
    RUNNER_LIMITS,
    _validate_runner_result,
    build_runner_command,
)


def test_profiles_are_fixed_classical_workloads_with_pinned_parameters() -> None:
    assert set(BENCHMARK_PROFILES) == {
        "rsa-2048-v1",
        "ecdsa-p256-v1",
        "ecdh-p256-v1",
        "aes-256-gcm-1k-v1",
    }
    assert all(
        profile.as_dict()["library_versions"] == {"cryptography": "50.0.2"}
        for profile in BENCHMARK_PROFILES.values()
    )
    assert BENCHMARK_PROFILES["rsa-2048-v1"].parameters["key_size_bits"] == 2048
    assert BENCHMARK_PROFILES["aes-256-gcm-1k-v1"].parameters["payload_bytes"] == 1024


def test_component_profile_matching_uses_algorithm_evidence() -> None:
    rsa = BENCHMARK_PROFILES["rsa-2048-v1"]
    ecdh = BENCHMARK_PROFILES["ecdh-p256-v1"]

    assert component_matches_profile(rsa, ("RSA", None))
    assert component_matches_profile(ecdh, ("ECDH", "P-256"))
    assert not component_matches_profile(rsa, ("ECDSA", None))


@pytest.mark.parametrize(
    ("profile_id", "operation"),
    [
        (profile.id, operation.key)
        for profile in PQC_BENCHMARK_PROFILES.values()
        for operation in profile.operations
    ],
)
def test_real_standardized_pqc_workloads_and_sizes(
    profile_id: str,
    operation: str,
) -> None:
    result = run_operation(profile_id, operation)
    metrics = result["metrics"]
    assert result["profile_version"] == "1.0"
    assert metrics["algorithm"].startswith(("ML-KEM-", "ML-DSA-"))
    assert metrics["sample_count"] == 30
    assert metrics["successful_operations"] == 30
    assert metrics["failed_operations"] == 0
    assert metrics["failure_codes"] == []
    assert metrics["average_latency_ms"] > 0
    assert result["environment"]["pqcrypto_version"] == "1.0.0"
    if operation == "key_generation":
        if profile_id.startswith("ml-kem"):
            module = {
                "ml-kem-512-v1": ml_kem_512,
                "ml-kem-768-v1": ml_kem_768,
                "ml-kem-1024-v1": ml_kem_1024,
            }[profile_id]
            assert metrics["public_key_size_bytes"] == module.PUBLIC_KEY_SIZE
            assert metrics["private_key_size_bytes"] == module.SECRET_KEY_SIZE
        else:
            module = {
                "ml-dsa-44-v1": ml_dsa_44,
                "ml-dsa-65-v1": ml_dsa_65,
                "ml-dsa-87-v1": ml_dsa_87,
            }[profile_id]
            assert metrics["public_key_size_bytes"] == module.PUBLIC_KEY_SIZE
            assert metrics["private_key_size_bytes"] == module.SECRET_KEY_SIZE
    sizes = _measurement_size_metadata(
        PQC_BENCHMARK_PROFILES[profile_id],
        operation,
        (
            (b"public", b"private")
            if operation == "key_generation"
            else (b"signature", b"private")
        ),
    )
    assert sizes["public_key_size_bytes"] is None or sizes["public_key_size_bytes"] > 0
    assert sizes["private_key_size_bytes"] is None or sizes["private_key_size_bytes"] > 0
    if profile_id.startswith("ml-dsa") and operation in {"sign", "verify"}:
        assert metrics["signature_size_bytes"] > 0
    if profile_id.startswith("ml-kem") and operation in {
        "encapsulation",
        "decapsulation",
    }:
        assert metrics["ciphertext_size_bytes"] > 0


def test_pqc_implementations_reject_malformed_keys_and_signatures() -> None:
    with pytest.raises(ValueError):
        ml_kem_512.decaps(b"bad", b"bad")
    with pytest.raises(ValueError):
        ml_dsa_44.verify(b"bad", b"message", b"bad")


@pytest.mark.parametrize(
    ("new", "old", "expected"),
    [(15.0, 10.0, 50.0), (5.0, 10.0, -50.0), (10.0, 0.0, None)],
)
def test_percent_delta_calculation_handles_zero_and_direction(
    new: float,
    old: float,
    expected: float | None,
) -> None:
    assert _percent_difference(new, old) == expected


def test_percent_delta_treats_missing_or_non_numeric_values_as_unavailable() -> None:
    assert _percent_difference(None, 10.0) is None


def test_comparison_records_percent_differences_and_environment_match() -> None:
    run = SimpleNamespace(id=uuid4(), twin_id=uuid4())
    classical = SimpleNamespace(
        id=uuid4(),
        runner_image_digest="sha256:" + "a" * 64,
        environment={
            "runtime": {
                "platform": "linux",
                "machine": "x86_64",
                "python_version": "3.13",
            },
            "limits": {"cpus": "0.5"},
            "network": "none",
        },
    )
    pqc = SimpleNamespace(
        id=uuid4(),
        runner_image_digest=classical.runner_image_digest,
        environment=classical.environment,
    )
    comparison = _comparison(
        run,
        classical,
        pqc,
        "sign",
        "sign_vs_sign",
        {
            "average_latency_ms": 10.0,
            "operations_per_second": 100.0,
            "signature_size_bytes": 64,
            "failed_operations": 0,
            "error_rate": 0.0,
        },
        {
            "average_latency_ms": 15.0,
            "operations_per_second": 80.0,
            "signature_size_bytes": 128,
            "failed_operations": 1,
            "error_rate": 0.1,
        },
    )

    assert comparison.environment_comparable is True
    assert comparison.derived_metrics["latency_overhead_percent"] == 50.0
    assert comparison.derived_metrics["throughput_difference_percent"] == -20.0
    assert comparison.derived_metrics["signature_size_difference_percent"] == 100.0
    assert comparison.derived_metrics["pqc_failed_operations"] == 1


def test_kem_round_trip_aggregates_measurements_without_inventing_percentiles() -> None:
    combined = _combine_kem_metrics(
        {
            "average_latency_ms": 2.0,
            "cpu_usage_percent": 20.0,
            "ciphertext_size_bytes": 1088,
            "successful_operations": 30,
            "failed_operations": 0,
            "peak_memory_bytes": 1024,
        },
        {
            "average_latency_ms": 3.0,
            "cpu_usage_percent": 40.0,
            "ciphertext_size_bytes": 1088,
            "successful_operations": 30,
            "failed_operations": 0,
            "peak_memory_bytes": 2048,
        },
    )

    assert combined["average_latency_ms"] == 5.0
    assert combined["median_latency_ms"] is None
    assert combined["p95_latency_ms"] is None
    assert combined["operations_per_second"] == 200.0
    assert combined["cpu_usage_percent"] == 30.0
    assert combined["peak_memory_bytes"] == 2048
    assert "median_latency_ms" in combined["unavailable_metrics"]


@pytest.mark.parametrize(
    ("role", "algorithm", "expected_algorithms", "supported"),
    [
        ("key_establishment", "ECDH", {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}, True),
        ("digital_signature", "ECDSA", {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}, True),
        ("symmetric_encryption", "AES", {None}, True),
        (None, None, {None}, False),
        ("certificate_public_key", "RSA", {None}, False),
    ],
)
def test_recommendations_follow_evidence_backed_cryptographic_roles(
    role: str | None,
    algorithm: str | None,
    expected_algorithms: set[str | None],
    supported: bool,
) -> None:
    twin_id = uuid4()
    run = SimpleNamespace(id=uuid4(), twin_id=twin_id)
    component = SimpleNamespace(
        id=uuid4(),
        twin_id=twin_id,
        cryptographic_role=role,
        algorithm=algorithm,
        confidence=Decimal("0.900"),
        source_kind="assessment_cbom",
        source_ref="cbom-ref",
        verification_status="observed",
        evidence={"observations": [{"observation_id": str(uuid4())}]},
    )
    recommendations = _recommendations_for_component(run, component)

    assert {item.proposed_algorithm for item in recommendations} == expected_algorithms
    assert all(item.supported_by_evidence is supported for item in recommendations)
    assert all(item.evidence["source_ref"] == "cbom-ref" for item in recommendations)


@pytest.mark.parametrize(
    ("profile_id", "operation"),
    [
        (profile.id, operation.key)
        for profile in BENCHMARK_PROFILES.values()
        for operation in profile.operations
    ],
)
def test_trusted_runner_collects_real_crypto_measurements(
    profile_id: str,
    operation: str,
) -> None:
    result = run_operation(profile_id, operation)
    metrics = result["metrics"]

    assert result["profile_id"] == profile_id
    assert result["operation_key"] == operation
    assert metrics["sample_count"] == 30
    assert metrics["successful_operations"] == 30
    assert metrics["failed_operations"] == 0
    assert metrics["error_rate"] == 0
    assert metrics["average_latency_ms"] > 0
    assert metrics["median_latency_ms"] > 0
    assert metrics["p95_latency_ms"] >= metrics["median_latency_ms"]
    assert metrics["operations_per_second"] > 0
    assert metrics["cpu_usage_percent"] >= 0
    if metrics["peak_memory_bytes"] is None:
        assert "peak_memory_bytes" in metrics["unavailable_metrics"]
    else:
        assert metrics["peak_memory_bytes"] > 0


def test_runner_command_enforces_network_filesystem_and_resource_limits() -> None:
    execution_id = UUID("01234567-89ab-cdef-0123-456789abcdef")
    lease_token = UUID("fedcba98-7654-3210-fedc-ba9876543210")
    command = build_runner_command(
        f"pqc-bench-{execution_id.hex[:20]}-{lease_token.hex}-key_generation",
        "sha256:" + "a" * 64,
        "rsa-2048-v1",
        "key_generation",
        execution_id=execution_id,
        lease_token=lease_token,
    )

    assert "--network" in command
    assert command[command.index("--network") + 1] == "none"
    assert "--read-only" in command
    assert "--cap-drop=ALL" in command
    assert "no-new-privileges:true" in command
    assert command[command.index("--user") + 1] == "10001:10001"
    assert f"pqcguard.execution_id={execution_id.hex}" in command
    assert f"pqcguard.lease_token={lease_token.hex}" in command
    assert command[command.index("--pids-limit") + 1] == str(
        RUNNER_LIMITS["pids"]
    )
    assert command[command.index("--memory") + 1] == RUNNER_LIMITS["memory"]
    assert command[command.index("--cpus") + 1] == RUNNER_LIMITS["cpus"]
    assert not {"--volume", "-v", "--publish", "-p", "--env", "-e"} & set(command)
    assert all("docker.sock" not in argument for argument in command)


def test_runner_command_rejects_untrusted_profile_or_container_name() -> None:
    execution_id = UUID("01234567-89ab-cdef-0123-456789abcdef")
    lease_token = UUID("fedcba98-7654-3210-fedc-ba9876543210")
    with pytest.raises(ValueError):
        build_runner_command(
            "pqc-bench-untrusted-key_generation",
            "sha256:" + "a" * 64,
            "rsa-2048-v1",
            "key_generation",
            execution_id=execution_id,
            lease_token=lease_token,
        )
    with pytest.raises(ValueError):
        build_runner_command(
            f"pqc-bench-{execution_id.hex[:20]}-{lease_token.hex}-key_generation",
            "sha256:" + "a" * 64,
            "arbitrary",
            "key_generation",
            execution_id=execution_id,
            lease_token=lease_token,
        )


def test_runner_output_validation_rejects_profile_mismatch() -> None:
    with pytest.raises(BenchmarkRunnerError, match="runner_profile_mismatch"):
        _validate_runner_result(
            {
                "profile_id": "ecdh-p256-v1",
                "operation_key": "key_generation",
                "metrics": {},
                "environment": {},
            },
            profile=BENCHMARK_PROFILES["rsa-2048-v1"],
            operation_key="key_generation",
        )


def test_execution_request_requires_explicit_consent_and_unique_components() -> None:
    from uuid import uuid4

    with pytest.raises(ValidationError):
        BenchmarkExecutionCreateRequest(
            profile_id="rsa-2048-v1",
            execution_authorization_confirmed=False,
        )

    component_id = uuid4()
    accepted = BenchmarkExecutionCreateRequest(
        profile_id="rsa-2048-v1",
        execution_authorization_confirmed=True,
        component_ids=[component_id],
    )
    assert accepted.component_ids == [component_id]

    with pytest.raises(ValidationError):
        BenchmarkExecutionCreateRequest(
            profile_id="rsa-2048-v1",
            execution_authorization_confirmed=True,
            component_ids=[component_id, component_id],
        )
