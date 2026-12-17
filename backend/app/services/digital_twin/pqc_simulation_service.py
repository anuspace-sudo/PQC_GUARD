from datetime import datetime, timezone
from decimal import Decimal
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.assessment import AssessmentRun
from app.models.digital_twin import (
    DigitalTwin,
    DigitalTwinBenchmarkExecution,
    DigitalTwinBenchmarkMeasurement,
    DigitalTwinComponent,
    DigitalTwinPqcBenchmarkComparison,
    DigitalTwinPqcImpactReport,
    DigitalTwinPqcMigrationRecommendation,
    DigitalTwinPqcSimulationRun,
)
from app.models.identity import User
from app.models.website import Website
from app.schemas.digital_twin import (
    BenchmarkExecutionResponse,
    BenchmarkMeasurementResponse,
    PqcBenchmarkComparisonResponse,
    PqcImpactReportResponse,
    PqcMigrationRecommendationResponse,
    PqcSimulationResponse,
)
from app.services.audit import record_audit_event
from app.services.digital_twin.benchmark_profiles import (
    ALL_BENCHMARK_PROFILES,
    BENCHMARK_PROFILE_VERSION,
    PQC_BENCHMARK_PROFILES,
)
from app.services.digital_twin.service import DigitalTwinNotFoundError

SIMULATION_AUTHORIZATION_POLICY_VERSION = "pqc-simulation-v1"
IMPACT_REPORT_VERSION = "1.0"
CLASSICAL_PROFILES = ("rsa-2048-v1", "ecdsa-p256-v1", "ecdh-p256-v1")
KEM_RECOMMENDATION_SETS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
DSA_RECOMMENDATION_SETS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


class ActivePqcSimulationExistsError(RuntimeError):
    pass


async def _authorized_twin(
    session: AsyncSession,
    twin_id: UUID,
    requester_id: UUID,
    *,
    lock: bool = False,
) -> DigitalTwin | None:
    statement = (
        select(DigitalTwin)
        .join(AssessmentRun, AssessmentRun.id == DigitalTwin.assessment_id)
        .join(Website, Website.id == AssessmentRun.website_id)
        .join(User, User.id == AssessmentRun.requested_by_user_id)
        .where(
            DigitalTwin.id == twin_id,
            DigitalTwin.created_by_user_id == requester_id,
            AssessmentRun.requested_by_user_id == requester_id,
            AssessmentRun.scope == "tls",
            AssessmentRun.status == "completed",
            AssessmentRun.completed_at.is_not(None),
            AssessmentRun.authorization_confirmed_at.is_not(None),
            AssessmentRun.authorization_policy_version != "",
            Website.owner_user_id == requester_id,
            Website.verified_at.is_not(None),
            User.status == "active",
        )
    )
    if lock:
        statement = statement.with_for_update()
    return await session.scalar(statement)


async def create_pqc_simulation(
    session: AsyncSession,
    twin_id: UUID,
    requester_id: UUID,
    authorization_confirmed: bool,
) -> UUID:
    if authorization_confirmed is not True:
        raise PermissionError("Explicit PQC simulation authorization is required")
    twin = await _authorized_twin(session, twin_id, requester_id, lock=True)
    if twin is None:
        raise DigitalTwinNotFoundError

    active = await session.scalar(
        select(DigitalTwinPqcSimulationRun.id).where(
            DigitalTwinPqcSimulationRun.twin_id == twin.id,
            DigitalTwinPqcSimulationRun.status.in_(("queued", "running")),
        )
    )
    if active is not None:
        raise ActivePqcSimulationExistsError

    run_id = uuid4()
    run = DigitalTwinPqcSimulationRun(
        id=run_id,
        twin_id=twin.id,
        requested_by_user_id=requester_id,
        source_twin_version=twin.version,
        profile_version=BENCHMARK_PROFILE_VERSION,
        authorization_confirmed_at=datetime.now(timezone.utc),
        authorization_policy_version=SIMULATION_AUTHORIZATION_POLICY_VERSION,
        status="queued",
    )
    session.add(run)
    await session.flush()

    components = list(
        (
            await session.scalars(
                select(DigitalTwinComponent)
                .where(
                    DigitalTwinComponent.twin_id == twin.id,
                    DigitalTwinComponent.component_type == "cryptographic",
                )
                .order_by(DigitalTwinComponent.id)
            )
        ).all()
    )
    session.add_all(
        [
            recommendation
            for component in components
            for recommendation in _recommendations_for_component(run, component)
        ]
    )

    profile_ids = (*CLASSICAL_PROFILES, *PQC_BENCHMARK_PROFILES.keys())
    now = datetime.now(timezone.utc)
    executions = []
    for profile_id in profile_ids:
        profile = ALL_BENCHMARK_PROFILES[profile_id]
        executions.append(
            DigitalTwinBenchmarkExecution(
                id=uuid4(),
                twin_id=twin.id,
                requested_by_user_id=requester_id,
                simulation_run_id=run.id,
                profile_id=profile.id,
                profile_version=BENCHMARK_PROFILE_VERSION,
                status="queued",
                execution_authorized_at=now,
                parameters={
                    **profile.parameters,
                    "warmup_iterations": profile.warmup_iterations,
                    "samples_per_repetition": profile.samples_per_repetition,
                    "repetitions": profile.repetitions,
                    "component_ids": [],
                },
            )
        )
    session.add_all(executions)
    await session.flush()
    record_audit_event(
        session,
        event_type="digital_twin.pqc_simulation_requested",
        actor_kind="user",
        actor_user_id=requester_id,
        target_user_id=requester_id,
        event_data={
            "simulation_id": str(run.id),
            "twin_id": str(twin.id),
            "child_benchmark_count": str(len(executions)),
            "twin_version": str(twin.version),
        },
    )
    await session.commit()
    return run.id


def _recommendations_for_component(
    run: DigitalTwinPqcSimulationRun,
    component: DigitalTwinComponent,
) -> list[DigitalTwinPqcMigrationRecommendation]:
    evidence = {
        "source_kind": component.source_kind,
        "source_ref": component.source_ref,
        "verification_status": component.verification_status,
        "evidence": component.evidence,
        "confidence": str(component.confidence),
    }
    role = component.cryptographic_role
    algorithm = component.algorithm
    if role == "key_establishment":
        return [
            _recommendation(
                run,
                component,
                algorithm,
                role,
                f"ML-KEM-{level}",
                f"ML-KEM-{level}",
                evidence,
                True,
                [
                    "Protocol and peer interoperability must be confirmed.",
                    "The Twin does not establish application-level compatibility.",
                    "This fixed benchmark does not simulate a hybrid protocol.",
                ],
            )
            for level in (512, 768, 1024)
        ]
    if role in {"digital_signature", "certificate_signature"}:
        return [
            _recommendation(
                run,
                component,
                algorithm,
                role,
                f"ML-DSA-{level}",
                f"ML-DSA-{level}",
                evidence,
                True,
                [
                    "Certificate, protocol, hardware and peer support require review.",
                    "This evidence does not establish application signing workflows.",
                ],
            )
            for level in (44, 65, 87)
        ]
    if role == "symmetric_encryption":
        return [
            _recommendation(
                run,
                component,
                algorithm,
                role,
                None,
                None,
                evidence,
                True,
                [
                    "Symmetric encryption is assessed separately; ML-KEM and "
                    "ML-DSA are not direct replacements for AES or other "
                    "symmetric ciphers."
                ],
            )
        ]
    return [
        _recommendation(
            run,
            component,
            algorithm,
            role,
            None,
            None,
            evidence,
            False,
            [
                "The cryptographic role is unknown or unconfirmed; no "
                "replacement is recommended from the available evidence."
            ],
        )
    ]


def _recommendation(
    run: DigitalTwinPqcSimulationRun,
    component: DigitalTwinComponent,
    original_algorithm: str | None,
    original_role: str | None,
    proposed_algorithm: str | None,
    parameter_set: str | None,
    evidence: dict[str, object],
    supported: bool,
    compatibility: list[str],
) -> DigitalTwinPqcMigrationRecommendation:
    return DigitalTwinPqcMigrationRecommendation(
        id=uuid4(),
        simulation_run_id=run.id,
        twin_id=run.twin_id,
        component_id=component.id,
        original_algorithm=original_algorithm,
        original_role=original_role,
        proposed_algorithm=proposed_algorithm,
        parameter_set=parameter_set,
        confidence=component.confidence,
        supported_by_evidence=supported,
        evidence=evidence,
        compatibility_considerations=compatibility,
    )


async def get_pqc_simulation(
    session: AsyncSession,
    twin_id: UUID,
    simulation_id: UUID,
    requester_id: UUID,
) -> PqcSimulationResponse:
    twin = await _authorized_twin(session, twin_id, requester_id)
    if twin is None:
        raise DigitalTwinNotFoundError
    run = await session.scalar(
        select(DigitalTwinPqcSimulationRun).where(
            DigitalTwinPqcSimulationRun.id == simulation_id,
            DigitalTwinPqcSimulationRun.twin_id == twin_id,
            DigitalTwinPqcSimulationRun.requested_by_user_id == requester_id,
        )
    )
    if run is None:
        raise DigitalTwinNotFoundError
    executions = list(
        (
            await session.scalars(
                select(DigitalTwinBenchmarkExecution)
                .where(
                    DigitalTwinBenchmarkExecution.simulation_run_id == run.id,
                    DigitalTwinBenchmarkExecution.twin_id == twin.id,
                )
                .order_by(DigitalTwinBenchmarkExecution.profile_id)
            )
        ).all()
    )
    execution_responses = []
    for execution in executions:
        measurements = list(
            (
                await session.scalars(
                    select(DigitalTwinBenchmarkMeasurement)
                    .where(
                        DigitalTwinBenchmarkMeasurement.execution_id
                        == execution.id,
                        DigitalTwinBenchmarkMeasurement.twin_id == twin.id,
                    )
                    .order_by(DigitalTwinBenchmarkMeasurement.operation_key)
                )
            ).all()
        )
        execution_responses.append(
            BenchmarkExecutionResponse(
                id=execution.id,
                twin_id=execution.twin_id,
                profile_id=execution.profile_id,
                profile_version=execution.profile_version,
                status=execution.status,
                parameters=execution.parameters,
                environment=execution.environment,
                runner_image_digest=execution.runner_image_digest,
                attempt_count=execution.attempt_count,
                failure_code=execution.failure_code,
                created_at=execution.created_at,
                started_at=execution.started_at,
                completed_at=execution.completed_at,
                measurements=[
                    BenchmarkMeasurementResponse.model_validate(row)
                    for row in measurements
                ],
            )
        )
    recommendations = list(
        (
            await session.scalars(
                select(DigitalTwinPqcMigrationRecommendation)
                .where(
                    DigitalTwinPqcMigrationRecommendation.simulation_run_id
                    == run.id
                )
                .order_by(
                    DigitalTwinPqcMigrationRecommendation.component_id,
                    DigitalTwinPqcMigrationRecommendation.parameter_set,
                )
            )
        ).all()
    )
    comparisons = list(
        (
            await session.scalars(
                select(DigitalTwinPqcBenchmarkComparison)
                .where(
                    DigitalTwinPqcBenchmarkComparison.simulation_run_id == run.id
                )
                .order_by(
                    DigitalTwinPqcBenchmarkComparison.comparison_kind,
                    DigitalTwinPqcBenchmarkComparison.operation_key,
                    DigitalTwinPqcBenchmarkComparison.pqc_execution_id,
                )
            )
        ).all()
    )
    report = await session.scalar(
        select(DigitalTwinPqcImpactReport).where(
            DigitalTwinPqcImpactReport.simulation_run_id == run.id
        )
    )
    return PqcSimulationResponse(
        id=run.id,
        twin_id=run.twin_id,
        source_twin_version=run.source_twin_version,
        profile_version=run.profile_version,
        status=run.status,
        failure_code=run.failure_code,
        environment=run.environment,
        runner_image_digest=run.runner_image_digest,
        created_at=run.created_at,
        started_at=run.started_at,
        completed_at=run.completed_at,
        benchmark_executions=execution_responses,
        recommendations=[
            PqcMigrationRecommendationResponse.model_validate(row)
            for row in recommendations
        ],
        comparisons=[
            PqcBenchmarkComparisonResponse.model_validate(row)
            for row in comparisons
        ],
        impact_report=(
            PqcImpactReportResponse.model_validate(report) if report else None
        ),
    )


async def list_pqc_simulations(
    session: AsyncSession,
    twin_id: UUID,
    requester_id: UUID,
) -> list[PqcSimulationResponse]:
    if await _authorized_twin(session, twin_id, requester_id) is None:
        raise DigitalTwinNotFoundError
    ids = list(
        (
            await session.scalars(
                select(DigitalTwinPqcSimulationRun.id)
                .where(
                    DigitalTwinPqcSimulationRun.twin_id == twin_id,
                    DigitalTwinPqcSimulationRun.requested_by_user_id == requester_id,
                )
                .order_by(DigitalTwinPqcSimulationRun.created_at.desc())
            )
        ).all()
    )
    return [
        await get_pqc_simulation(session, twin_id, run_id, requester_id)
        for run_id in ids
    ]


async def refresh_simulation_for_execution(
    session: AsyncSession,
    simulation_run_id: UUID,
) -> None:
    run = await session.scalar(
        select(DigitalTwinPqcSimulationRun)
        .where(DigitalTwinPqcSimulationRun.id == simulation_run_id)
        .with_for_update()
    )
    if run is None or run.status in {"completed", "partial", "failed"}:
        return
    executions = list(
        (
            await session.scalars(
                select(DigitalTwinBenchmarkExecution).where(
                    DigitalTwinBenchmarkExecution.simulation_run_id == run.id
                )
            )
        ).all()
    )
    if not executions:
        return
    active_statuses = {"queued", "running", "cancelling"}
    if any(execution.status in active_statuses for execution in executions):
        run.status = "running"
        run.started_at = run.started_at or datetime.now(timezone.utc)
        return

    completed = [row for row in executions if row.status == "completed"]
    if len(completed) == len(executions):
        run.status = "completed"
    elif completed:
        run.status = "partial"
    else:
        run.status = "failed"
    run.completed_at = datetime.now(timezone.utc)
    run.failure_code = (
        "benchmark_children_failed"
        if run.status in {"partial", "failed"}
        else None
    )
    run.runner_image_digest = _single_or_none(
        row.runner_image_digest for row in completed
    )
    run.environment = _shared_environment(completed)
    comparisons = await _create_comparisons(session, run, executions)
    impact = _build_impact_report(run, executions, comparisons)
    session.add(
        DigitalTwinPqcImpactReport(
            id=uuid4(),
            simulation_run_id=run.id,
            twin_id=run.twin_id,
            report_version=IMPACT_REPORT_VERSION,
            findings=impact,
        )
    )
    record_audit_event(
        session,
        event_type="digital_twin.pqc_simulation_completed",
        actor_kind="system",
        target_user_id=run.requested_by_user_id,
        event_data={
            "simulation_id": str(run.id),
            "status": run.status,
            "comparison_count": str(comparisons),
        },
    )


def _single_or_none(values) -> str | None:
    unique = {value for value in values if value}
    return next(iter(unique)) if len(unique) == 1 else None


def _shared_environment(
    executions: list[DigitalTwinBenchmarkExecution],
) -> dict[str, object] | None:
    if not executions:
        return None
    environments = [row.environment for row in executions if row.environment]
    if not environments:
        return None
    return {
        "platform": environments[0].get("runtime", {}).get("platform"),
        "machine": environments[0].get("runtime", {}).get("machine"),
        "python_version": environments[0].get("runtime", {}).get("python_version"),
        "runner_image_digests": sorted(
            {row.runner_image_digest for row in executions if row.runner_image_digest}
        ),
        "limits": environments[0].get("limits"),
        "note": "The environment is recorded per child execution; runs may differ if image digests differ.",
    }


async def _create_comparisons(
    session: AsyncSession,
    run: DigitalTwinPqcSimulationRun,
    executions: list[DigitalTwinBenchmarkExecution],
) -> int:
    by_profile = {row.profile_id: row for row in executions}
    measurement_rows = list(
        (
            await session.scalars(
                select(DigitalTwinBenchmarkMeasurement).where(
                    DigitalTwinBenchmarkMeasurement.execution_id.in_(
                        [row.id for row in executions if row.status == "completed"]
                    )
                )
            )
        ).all()
    )
    measurements = {
        (row.execution_id, row.operation_key): row.metrics for row in measurement_rows
    }
    comparisons: list[DigitalTwinPqcBenchmarkComparison] = []
    for profile_id in PQC_BENCHMARK_PROFILES:
        pqc_execution = by_profile.get(profile_id)
        if pqc_execution is None or pqc_execution.status != "completed":
            continue
        is_kem = profile_id.startswith("ml-kem-")
        classical_profiles = (
            ("rsa-2048-v1", "ecdh-p256-v1")
            if is_kem
            else ("rsa-2048-v1", "ecdsa-p256-v1")
        )
        for classical_profile in classical_profiles:
            classical_execution = by_profile.get(classical_profile)
            if classical_execution is None or classical_execution.status != "completed":
                continue
            operation_pairs = (
                (("key_generation", "key_generation", "key_generation"),)
                if is_kem
                else (
                    ("key_generation", "key_generation", "key_generation"),
                    ("sign", "sign", "sign"),
                    ("verify", "verify", "verify"),
                )
            )
            for pqc_op, classical_op, comparison_kind in operation_pairs:
                pqc_metrics = measurements.get((pqc_execution.id, pqc_op))
                classical_metrics = measurements.get(
                    (classical_execution.id, classical_op)
                )
                if pqc_metrics is None or classical_metrics is None:
                    continue
                comparisons.append(
                    _comparison(
                        run,
                        classical_execution,
                        pqc_execution,
                        comparison_kind,
                        f"{pqc_op}_vs_{classical_op}",
                        classical_metrics,
                        pqc_metrics,
                    )
                )
            if is_kem:
                pqc_enc = measurements.get((pqc_execution.id, "encapsulation"))
                pqc_dec = measurements.get((pqc_execution.id, "decapsulation"))
                classical_establish_op = (
                    "key_establishment"
                    if classical_profile == "rsa-2048-v1"
                    else "establish"
                )
                classical_metrics = measurements.get(
                    (classical_execution.id, classical_establish_op)
                )
                if pqc_enc and pqc_dec and classical_metrics:
                    combined_pqc = _combine_kem_metrics(pqc_enc, pqc_dec)
                    comparisons.append(
                        _comparison(
                            run,
                            classical_execution,
                            pqc_execution,
                            "key_establishment_round_trip",
                            "encapsulation_plus_decapsulation",
                            classical_metrics,
                            combined_pqc,
                        )
                    )
    session.add_all(comparisons)
    await session.flush()
    return len(comparisons)


def _combine_kem_metrics(
    encapsulation: dict[str, object],
    decapsulation: dict[str, object],
) -> dict[str, object]:
    latency = _number(encapsulation.get("average_latency_ms"))
    decapsulation_latency = _number(decapsulation.get("average_latency_ms"))
    combined_latency = (
        latency + decapsulation_latency
        if latency is not None and decapsulation_latency is not None
        else None
    )
    successes = min(
        int(encapsulation.get("successful_operations", 0)),
        int(decapsulation.get("successful_operations", 0)),
    )
    failures = int(encapsulation.get("failed_operations", 0)) + int(
        decapsulation.get("failed_operations", 0)
    )
    cpu_values = [
        _number(encapsulation.get("cpu_usage_percent")),
        _number(decapsulation.get("cpu_usage_percent")),
    ]
    cpu = (
        sum(value for value in cpu_values if value is not None)
        / len([value for value in cpu_values if value is not None])
        if any(value is not None for value in cpu_values)
        else None
    )
    return {
        "average_latency_ms": combined_latency,
        "median_latency_ms": None,
        "p95_latency_ms": None,
        "operations_per_second": (
            1000 / combined_latency if combined_latency and combined_latency > 0 else None
        ),
        "cpu_usage_percent": cpu,
        "peak_memory_bytes": max(
            value
            for value in (
                encapsulation.get("peak_memory_bytes"),
                decapsulation.get("peak_memory_bytes"),
            )
            if isinstance(value, int)
        )
        if any(
            isinstance(value, int)
            for value in (
                encapsulation.get("peak_memory_bytes"),
                decapsulation.get("peak_memory_bytes"),
            )
        )
        else None,
        "ciphertext_size_bytes": encapsulation.get("ciphertext_size_bytes"),
        "successful_operations": successes,
        "failed_operations": failures,
        "error_rate": failures / (successes + failures) if successes + failures else 1,
        "sample_count": successes + failures,
        "unavailable_metrics": ["median_latency_ms", "p95_latency_ms"],
    }


def _comparison(
    run: DigitalTwinPqcSimulationRun,
    classical: DigitalTwinBenchmarkExecution,
    pqc: DigitalTwinBenchmarkExecution,
    kind: str,
    operation_key: str,
    classical_metrics: dict[str, object],
    pqc_metrics: dict[str, object],
) -> DigitalTwinPqcBenchmarkComparison:
    comparable = (
        classical.runner_image_digest is not None
        and classical.runner_image_digest == pqc.runner_image_digest
        and _environment_signature(classical.environment)
        == _environment_signature(pqc.environment)
    )
    numeric_metrics = {
        "latency_overhead_percent": "average_latency_ms",
        "throughput_difference_percent": "operations_per_second",
        "cpu_usage_difference_percent": "cpu_usage_percent",
        "memory_difference_percent": "peak_memory_bytes",
        "public_key_size_difference_percent": "public_key_size_bytes",
        "private_key_size_difference_percent": "private_key_size_bytes",
        "ciphertext_size_difference_percent": "ciphertext_size_bytes",
        "signature_size_difference_percent": "signature_size_bytes",
    }
    derived = {
        key: _percent_difference(
            _number(pqc_metrics.get(metric)),
            _number(classical_metrics.get(metric)),
        )
        for key, metric in numeric_metrics.items()
    }
    derived.update(
        {
            "classical_failed_operations": classical_metrics.get("failed_operations"),
            "pqc_failed_operations": pqc_metrics.get("failed_operations"),
            "classical_error_rate": classical_metrics.get("error_rate"),
            "pqc_error_rate": pqc_metrics.get("error_rate"),
            "formula": "(PQC - classical) / classical * 100; null when inputs are missing or classical is zero",
        }
    )
    limitation = None
    if kind == "key_establishment_round_trip":
        limitation = (
            "Composite comparison: RSA-OAEP key transport or one ECDH exchange "
            "is not operation-for-operation equivalent to a KEM round trip."
        )
    if not comparable:
        limitation = (
            (limitation + " " if limitation else "")
            + "Runner image or environment differs; treat derived comparisons as non-controlled."
        )
    return DigitalTwinPqcBenchmarkComparison(
        id=uuid4(),
        simulation_run_id=run.id,
        twin_id=run.twin_id,
        classical_execution_id=classical.id,
        pqc_execution_id=pqc.id,
        comparison_kind=kind,
        operation_key=operation_key,
        classical_metrics=classical_metrics,
        pqc_metrics=pqc_metrics,
        derived_metrics=derived,
        environment_comparable=comparable,
        limitation=limitation,
    )


def _environment_signature(environment: dict[str, object] | None) -> tuple[object, ...]:
    if not environment:
        return ()
    runtime = environment.get("runtime")
    runtime = runtime if isinstance(runtime, dict) else {}
    return (
        runtime.get("platform"),
        runtime.get("machine"),
        runtime.get("python_version"),
        environment.get("limits"),
        environment.get("network"),
    )


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _percent_difference(new: float | None, old: float | None) -> float | None:
    if new is None or old is None or old == 0:
        return None
    return (new - old) / old * 100


def _build_impact_report(
    run: DigitalTwinPqcSimulationRun,
    executions: list[DigitalTwinBenchmarkExecution],
    comparisons: int,
) -> dict[str, object]:
    return {
        "profile_version": BENCHMARK_PROFILE_VERSION,
        "comparison_count": comparisons,
        "completed_benchmark_profiles": [
            row.profile_id for row in executions if row.status == "completed"
        ],
        "failed_benchmark_profiles": [
            {"profile_id": row.profile_id, "failure_code": row.failure_code}
            for row in executions
            if row.status != "completed"
        ],
        "comparison_method": {
            "latency": "percentage difference of average operation latency",
            "throughput": "percentage difference of successful operations per second",
            "cpu": "percentage difference of process CPU usage",
            "memory": "percentage difference of process peak RSS; null when unavailable",
            "sizes": "percentage difference of measured serialized byte lengths",
            "unavailable": "missing measurements and zero classical denominators yield null",
        },
        "limitations": [
            "Digital Twin evidence is partial and does not prove every application cryptographic use.",
            "TLS observations and dependency manifests do not reveal all application workflows.",
            "AES and other symmetric encryption require a separate security assessment; they are not ML-KEM or ML-DSA replacements.",
            "Benchmark results describe fixed harnesses, not customer code or production compatibility.",
            "Results depend on hardware, operating system, runtime, crypto library and the recorded profile configuration.",
        ],
        "simulation_id": str(run.id),
    }
