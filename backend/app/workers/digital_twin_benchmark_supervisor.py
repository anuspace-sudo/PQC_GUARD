import asyncio
import json
import logging
import re
import socket
from dataclasses import dataclass
from datetime import timedelta
from uuid import UUID, uuid4

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.sql.elements import ColumnElement

from app.core.database import create_database_engine
from app.models.assessment import AssessmentRun
from app.models.digital_twin import (
    DigitalTwin,
    DigitalTwinBenchmarkExecution,
    DigitalTwinBenchmarkMeasurement,
    DigitalTwinPqcSimulationRun,
)
from app.models.identity import User
from app.models.website import Website
from app.schemas.digital_twin import BenchmarkMetrics
from app.services.audit import record_audit_event
from app.services.digital_twin.benchmark_profiles import (
    BenchmarkProfile,
    BENCHMARK_LIBRARY_VERSIONS,
    PQC_LIBRARY_VERSIONS,
    get_benchmark_profile,
)
from app.services.digital_twin.pqc_simulation_service import (
    refresh_simulation_for_execution,
)

logger = logging.getLogger(__name__)

RUNNER_IMAGE = "pqcguard-digital-twin-runner:1.0"
RUNNER_TIMEOUT_SECONDS = 120
MAX_CAPTURED_OUTPUT_BYTES = 16_384
MAX_ATTEMPTS = 3
RUNNER_LIMITS = {
    "cpus": "0.5",
    "memory": "256m",
    "memory_swap": "256m",
    "pids": 32,
    "tmpfs_bytes": 16 * 1024 * 1024,
}


class BenchmarkSupervisorSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    postgres_user: str = "pqc_guard"
    postgres_password: SecretStr
    postgres_db: str = "pqc_guard"
    postgres_host: str = "postgres"
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    poll_interval_seconds: float = Field(
        default=1.0,
        gt=0,
        validation_alias="DIGITAL_TWIN_BENCHMARK_POLL_INTERVAL_SECONDS",
    )
    lease_duration_seconds: int = Field(
        default=90,
        ge=15,
        validation_alias="DIGITAL_TWIN_BENCHMARK_LEASE_SECONDS",
    )
    heartbeat_interval_seconds: int = Field(default=20, ge=1)
    max_attempts: int = Field(
        default=3,
        ge=1,
        le=3,
        validation_alias="DIGITAL_TWIN_BENCHMARK_MAX_ATTEMPTS",
    )

    @property
    def database_url(self):
        from sqlalchemy.engine import URL

        return URL.create(
            "postgresql+asyncpg",
            username=self.postgres_user,
            password=self.postgres_password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )

    @model_validator(mode="after")
    def validate_lease_timing(self) -> "BenchmarkSupervisorSettings":
        if self.heartbeat_interval_seconds >= self.lease_duration_seconds:
            raise ValueError("Heartbeat interval must be shorter than the lease")
        return self


@dataclass(frozen=True)
class BenchmarkClaim:
    execution_id: UUID
    twin_id: UUID
    worker_id: str
    lease_token: UUID
    attempt_count: int
    cancellation_recovery: bool = False
    cleanup_only: bool = False


class BenchmarkLeaseLostError(RuntimeError):
    pass


class BenchmarkCancelledError(RuntimeError):
    pass


class BenchmarkRunnerError(RuntimeError):
    def __init__(self, failure_code: str) -> None:
        super().__init__(failure_code)
        self.failure_code = failure_code


def _live_claim_condition(claim: BenchmarkClaim) -> ColumnElement[bool]:
    return and_(
        DigitalTwinBenchmarkExecution.id == claim.execution_id,
        DigitalTwinBenchmarkExecution.twin_id == claim.twin_id,
        DigitalTwinBenchmarkExecution.status == "running",
        DigitalTwinBenchmarkExecution.worker_id == claim.worker_id,
        DigitalTwinBenchmarkExecution.lease_token == claim.lease_token,
        DigitalTwinBenchmarkExecution.attempt_count == claim.attempt_count,
        DigitalTwinBenchmarkExecution.lease_expires_at > func.now(),
    )


class BenchmarkSupervisor:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: BenchmarkSupervisorSettings,
        *,
        worker_id: str | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._worker_id = worker_id or f"{socket.gethostname()[:64]}:{uuid4().hex}"

    async def claim_next(self) -> BenchmarkClaim | None:
        claimable = or_(
            DigitalTwinBenchmarkExecution.status == "queued",
            and_(
                DigitalTwinBenchmarkExecution.status.in_(("running", "cancelling")),
                or_(
                    DigitalTwinBenchmarkExecution.lease_expires_at.is_(None),
                    DigitalTwinBenchmarkExecution.lease_expires_at <= func.now(),
                ),
            ),
        )
        async with self._session_factory() as session:
            async with session.begin():
                execution = await session.scalar(
                    select(DigitalTwinBenchmarkExecution)
                    .where(claimable)
                    .order_by(
                        DigitalTwinBenchmarkExecution.created_at,
                        DigitalTwinBenchmarkExecution.id,
                    )
                    .with_for_update(skip_locked=True)
                    .limit(1)
                )
                if execution is None:
                    return None
                condition = _claimable_execution_condition(execution)
                cancellation_recovery = execution.status == "cancelling"
                cleanup_only = (
                    execution.attempt_count >= self._settings.max_attempts
                    and not cancellation_recovery
                )

                token = uuid4()
                next_attempt = execution.attempt_count + 1
                result = await session.execute(
                    update(DigitalTwinBenchmarkExecution)
                    .where(condition)
                    .values(
                        status="cancelling" if cancellation_recovery else "running",
                        worker_id=self._worker_id,
                        lease_token=token,
                        lease_expires_at=func.now()
                        + timedelta(seconds=self._settings.lease_duration_seconds),
                        attempt_count=(
                            execution.attempt_count
                            if cancellation_recovery or cleanup_only
                            else next_attempt
                        ),
                        started_at=func.coalesce(
                            DigitalTwinBenchmarkExecution.started_at, func.now()
                        ),
                        failure_code=None,
                        updated_at=func.now(),
                    )
                )
                if result.rowcount != 1:
                    return None
                if execution.simulation_run_id is not None:
                    await session.execute(
                        update(DigitalTwinPqcSimulationRun)
                        .where(
                            DigitalTwinPqcSimulationRun.id
                            == execution.simulation_run_id,
                            DigitalTwinPqcSimulationRun.status == "queued",
                        )
                        .values(
                            status="running",
                            started_at=func.now(),
                        )
                    )
                return BenchmarkClaim(
                    execution_id=execution.id,
                    twin_id=execution.twin_id,
                    worker_id=self._worker_id,
                    lease_token=token,
                    attempt_count=(
                        execution.attempt_count
                        if cancellation_recovery or cleanup_only
                        else next_attempt
                    ),
                    cancellation_recovery=cancellation_recovery,
                    cleanup_only=cleanup_only,
                )

    async def heartbeat(self, claim: BenchmarkClaim) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                result = await session.execute(
                    update(DigitalTwinBenchmarkExecution)
                    .where(_live_claim_condition(claim))
                    .values(
                        lease_expires_at=func.now()
                        + timedelta(seconds=self._settings.lease_duration_seconds),
                        updated_at=func.now(),
                    )
                )
                if result.rowcount == 1:
                    return
                row = (
                    await session.execute(
                        select(
                            DigitalTwinBenchmarkExecution.status,
                            DigitalTwinBenchmarkExecution.lease_token,
                        ).where(
                            DigitalTwinBenchmarkExecution.id == claim.execution_id
                        )
                    )
                ).one_or_none()
                if (
                    row is not None
                    and row.status == "cancelling"
                    and row.lease_token == claim.lease_token
                ):
                    raise BenchmarkCancelledError
                raise BenchmarkLeaseLostError

    async def run_once(self) -> bool:
        claim = await self.claim_next()
        if claim is None:
            return False
        try:
            await self._run_claim(claim)
        except BenchmarkCancelledError:
            await self._finish_cancelled(claim)
        except BenchmarkLeaseLostError:
            logger.info(
                "Benchmark result discarded after lease loss",
                extra={"execution_id": str(claim.execution_id)},
            )
        except Exception as error:
            failure_code = (
                error.failure_code
                if isinstance(error, BenchmarkRunnerError)
                else "benchmark_supervisor_error"
            )
            logger.warning(
                "Benchmark execution failed with code %s",
                failure_code,
                extra={"execution_id": str(claim.execution_id)},
            )
            await self._record_failure(claim, failure_code)
        return True

    async def run_forever(self, stop_event: asyncio.Event | None = None) -> None:
        stop = stop_event or asyncio.Event()
        while not stop.is_set():
            try:
                claimed = await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception as error:
                logger.error(
                    "Benchmark supervisor iteration failed with %s",
                    type(error).__name__,
                )
                claimed = False
            if not claimed:
                try:
                    await asyncio.wait_for(
                        stop.wait(),
                        timeout=self._settings.poll_interval_seconds,
                    )
                except asyncio.TimeoutError:
                    pass

    async def _run_claim(self, claim: BenchmarkClaim) -> None:
        async with self._session_factory() as session:
            execution = await session.scalar(
                select(DigitalTwinBenchmarkExecution).where(
                    DigitalTwinBenchmarkExecution.id == claim.execution_id,
                    DigitalTwinBenchmarkExecution.twin_id == claim.twin_id,
                    DigitalTwinBenchmarkExecution.worker_id == claim.worker_id,
                    DigitalTwinBenchmarkExecution.lease_token == claim.lease_token,
                    DigitalTwinBenchmarkExecution.status.in_(
                        ("running", "cancelling")
                    ),
                )
            )
            if execution is None:
                raise BenchmarkLeaseLostError
            profile_id = execution.profile_id
            parameters = dict(execution.parameters)
        profile = get_benchmark_profile(profile_id)
        if profile is None:
            raise BenchmarkRunnerError("unsupported_profile")
        if claim.cleanup_only:
            await _remove_execution_containers(claim.execution_id)
            await self._record_failure(claim, "attempts_exhausted")
            return
        if execution.status == "cancelling" or claim.cancellation_recovery:
            await _remove_execution_containers(claim.execution_id)
            await self._finish_cancelled(claim)
            return
        await _remove_execution_containers(claim.execution_id)
        image_digest = await self._inspect_runner_image()
        operation_results: list[dict[str, object]] = []
        runtime_info: dict[str, object] | None = None
        for operation in profile.operations:
            await self.heartbeat(claim)
            raw_result = await self._run_container_operation(
                claim,
                profile.id,
                operation.key,
                image_digest,
            )
            result = _validate_runner_result(
                raw_result,
                profile=profile,
                operation_key=operation.key,
            )
            environment = result["environment"]
            expected_versions = {
                **BENCHMARK_LIBRARY_VERSIONS,
                **PQC_LIBRARY_VERSIONS,
            }
            profile_versions = (
                profile.library_versions or BENCHMARK_LIBRARY_VERSIONS
            )
            if any(
                environment.get(f"{library}_version") != expected
                for library, expected in expected_versions.items()
                if library in profile_versions
            ):
                raise BenchmarkRunnerError("runner_library_version_mismatch")
            runtime_info = runtime_info or environment
            operation_results.append(result)
        await self._complete_claim(
            claim,
            profile_id,
            parameters,
            operation_results,
            runtime_info or {},
            image_digest,
        )

    async def _inspect_runner_image(self) -> str:
        return_code, output = await _bounded_docker_command(
            [
                "docker",
                "image",
                "inspect",
                "--format",
                "{{.Id}}",
                RUNNER_IMAGE,
            ],
            timeout_seconds=15,
        )
        digest = output.decode("ascii", errors="ignore").strip()
        if return_code != 0 or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None:
            raise BenchmarkRunnerError("runner_image_unavailable")
        return digest

    async def _run_container_operation(
        self,
        claim: BenchmarkClaim,
        profile_id: str,
        operation_key: str,
        image_digest: str,
    ) -> dict[str, object]:
        container_name = (
            f"pqc-bench-{claim.execution_id.hex[:20]}-"
            f"{claim.lease_token.hex}-{operation_key}"
        )
        await _remove_container_if_present(container_name)
        command = build_runner_command(
            container_name,
            image_digest,
            profile_id,
            operation_key,
            execution_id=claim.execution_id,
            lease_token=claim.lease_token,
        )
        process = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        output = bytearray()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + RUNNER_TIMEOUT_SECONDS
        last_heartbeat = loop.time()
        try:
            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise BenchmarkRunnerError("execution_timeout")
                try:
                    chunk = await asyncio.wait_for(
                        process.stdout.read(4096),
                        timeout=min(1.0, remaining),
                    )
                except asyncio.TimeoutError:
                    if (
                        loop.time() - last_heartbeat
                        >= self._settings.heartbeat_interval_seconds
                    ):
                        await self.heartbeat(claim)
                        last_heartbeat = loop.time()
                    continue
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > MAX_CAPTURED_OUTPUT_BYTES:
                    raise BenchmarkRunnerError("runner_output_limit_exceeded")
            try:
                return_code = await asyncio.wait_for(
                    process.wait(),
                    timeout=max(0.1, deadline - loop.time()),
                )
            except asyncio.TimeoutError as error:
                raise BenchmarkRunnerError("execution_timeout") from error
            if return_code != 0:
                raise _runner_error_code(bytes(output))
            try:
                parsed = json.loads(output.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise BenchmarkRunnerError("runner_output_invalid") from error
            if not isinstance(parsed, dict):
                raise BenchmarkRunnerError("runner_output_invalid")
            if parsed.get("profile_id") != profile_id:
                raise BenchmarkRunnerError("runner_profile_mismatch")
            if parsed.get("operation_key") != operation_key:
                raise BenchmarkRunnerError("runner_operation_mismatch")
            if parsed.get("runner_image_digest") not in (None, image_digest):
                raise BenchmarkRunnerError("runner_image_mismatch")
            return parsed
        except (BenchmarkCancelledError, BenchmarkLeaseLostError):
            await _stop_container(container_name)
            raise
        except asyncio.CancelledError:
            await _stop_container(container_name)
            if process.returncode is None:
                process.terminate()
                try:
                    await asyncio.wait_for(process.wait(), timeout=5)
                except asyncio.TimeoutError:
                    process.kill()
                    await process.wait()
            raise
        except Exception:
            await _stop_container(container_name)
            raise
        finally:
            await _remove_container_if_present(container_name)

    async def _complete_claim(
        self,
        claim: BenchmarkClaim,
        profile_id: str,
        parameters: dict[str, object],
        results: list[dict[str, object]],
        runtime_info: dict[str, object],
        image_digest: str,
    ) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                execution = await session.scalar(
                    select(DigitalTwinBenchmarkExecution)
                    .where(_live_claim_condition(claim))
                    .with_for_update()
                )
                if execution is None:
                    raise BenchmarkLeaseLostError
                twin = await session.scalar(
                    select(DigitalTwin)
                    .join(
                        AssessmentRun,
                        AssessmentRun.id == DigitalTwin.assessment_id,
                    )
                    .join(Website, Website.id == AssessmentRun.website_id)
                    .join(User, User.id == AssessmentRun.requested_by_user_id)
                    .where(
                        DigitalTwin.id == execution.twin_id,
                        DigitalTwin.created_by_user_id
                        == execution.requested_by_user_id,
                        AssessmentRun.requested_by_user_id
                        == execution.requested_by_user_id,
                        AssessmentRun.scope == "tls",
                        AssessmentRun.status == "completed",
                        AssessmentRun.completed_at.is_not(None),
                        AssessmentRun.authorization_confirmed_at.is_not(None),
                        AssessmentRun.authorization_policy_version != "",
                        Website.owner_user_id == execution.requested_by_user_id,
                        Website.verified_at.is_not(None),
                        User.status == "active",
                    )
                    .with_for_update()
                )
                if twin is None:
                    await self._set_terminal_failure(
                        session,
                        claim,
                        execution.requested_by_user_id,
                        "authorization_revoked",
                    )
                    return

                component_ids = [
                    UUID(value)
                    for value in parameters.get("component_ids", [])
                ]
                inserted: list[DigitalTwinBenchmarkMeasurement] = []
                for result in results:
                    profile = get_benchmark_profile(profile_id)
                    if profile is None:
                        raise BenchmarkRunnerError("unsupported_profile")
                    metrics = BenchmarkMetrics.model_validate(
                        result["metrics"]
                    ).model_dump(mode="json")
                    component_targets: list[UUID | None] = component_ids or [None]
                    for component_id in component_targets:
                        inserted.append(
                            DigitalTwinBenchmarkMeasurement(
                                id=uuid4(),
                                execution_id=execution.id,
                                twin_id=execution.twin_id,
                                component_id=component_id,
                                operation_key=str(result["operation_key"]),
                                algorithm=str(result["metrics"]["algorithm"]),
                                parameters={
                                    **profile.parameters,
                                    "warmup_iterations": profile.warmup_iterations,
                                    "samples_per_repetition": (
                                        profile.samples_per_repetition
                                    ),
                                    "repetitions": profile.repetitions,
                                },
                                metrics=metrics,
                            )
                        )
                session.add_all(inserted)
                await session.flush()
                completed = await session.execute(
                    update(DigitalTwinBenchmarkExecution)
                    .where(_live_claim_condition(claim))
                    .values(
                        environment={
                            "runtime": _sanitize_environment(runtime_info),
                            "limits": dict(RUNNER_LIMITS),
                            "network": "none",
                            "published_ports": [],
                            "mounts": [],
                            "runner_image": RUNNER_IMAGE,
                        },
                        runner_image_digest=image_digest,
                        status="completed",
                        completed_at=func.now(),
                        worker_id=None,
                        lease_token=None,
                        lease_expires_at=None,
                        failure_code=None,
                        updated_at=func.now(),
                    )
                )
                if completed.rowcount != 1:
                    raise BenchmarkLeaseLostError
                record_audit_event(
                    session,
                    event_type="digital_twin.benchmark_completed",
                    actor_kind="system",
                    target_user_id=execution.requested_by_user_id,
                    event_data={
                        "execution_id": str(execution.id),
                        "twin_id": str(execution.twin_id),
                        "measurement_count": str(len(inserted)),
                    },
                )
                if execution.simulation_run_id is not None:
                    await refresh_simulation_for_execution(
                        session, execution.simulation_run_id
                    )

    async def _set_terminal_failure(
        self,
        session: AsyncSession,
        claim: BenchmarkClaim,
        requester_id: UUID,
        failure_code: str,
    ) -> None:
        execution = await session.scalar(
            select(DigitalTwinBenchmarkExecution)
            .where(_live_claim_condition(claim))
            .with_for_update()
        )
        if execution is None:
            raise BenchmarkLeaseLostError
        result = await session.execute(
            update(DigitalTwinBenchmarkExecution)
            .where(_live_claim_condition(claim))
            .values(
                status="failed",
                failure_code=failure_code,
                completed_at=func.now(),
                worker_id=None,
                lease_token=None,
                lease_expires_at=None,
                updated_at=func.now(),
            )
        )
        if result.rowcount != 1:
            raise BenchmarkLeaseLostError
        record_audit_event(
            session,
            event_type="digital_twin.benchmark_failed",
            actor_kind="system",
            target_user_id=requester_id,
            event_data={
                "execution_id": str(claim.execution_id),
                "failure_code": failure_code,
            },
        )
        if execution.simulation_run_id is not None:
            await refresh_simulation_for_execution(
                session, execution.simulation_run_id
            )

    async def _record_failure(
        self,
        claim: BenchmarkClaim,
        failure_code: str,
    ) -> None:
        if failure_code not in {
            "unsupported_profile",
            "runner_image_unavailable",
            "runner_library_version_mismatch",
            "execution_timeout",
            "runner_output_limit_exceeded",
            "runner_output_invalid",
            "benchmark_operation_failed",
            "runner_profile_mismatch",
            "runner_operation_mismatch",
            "runner_image_mismatch",
            "runner_cleanup_failed",
            "attempts_exhausted",
            "benchmark_supervisor_error",
        }:
            failure_code = "benchmark_supervisor_error"
        async with self._session_factory() as session:
            async with session.begin():
                execution = await session.scalar(
                    select(DigitalTwinBenchmarkExecution)
                    .where(_live_claim_condition(claim))
                    .with_for_update()
                )
                if execution is None:
                    raise BenchmarkLeaseLostError
                result = await session.execute(
                    update(DigitalTwinBenchmarkExecution)
                    .where(_live_claim_condition(claim))
                    .values(
                        status="failed",
                        failure_code=failure_code,
                        completed_at=func.now(),
                        worker_id=None,
                        lease_token=None,
                        lease_expires_at=None,
                        updated_at=func.now(),
                    )
                )
                if result.rowcount != 1:
                    raise BenchmarkLeaseLostError
                record_audit_event(
                    session,
                    event_type="digital_twin.benchmark_failed",
                    actor_kind="system",
                    target_user_id=execution.requested_by_user_id,
                    event_data={
                        "execution_id": str(execution.id),
                        "failure_code": failure_code,
                    },
                )
                if execution.simulation_run_id is not None:
                    await refresh_simulation_for_execution(
                        session, execution.simulation_run_id
                    )

    async def _finish_cancelled(self, claim: BenchmarkClaim) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                result = await session.execute(
                    update(DigitalTwinBenchmarkExecution)
                    .where(
                        DigitalTwinBenchmarkExecution.id == claim.execution_id,
                        DigitalTwinBenchmarkExecution.twin_id == claim.twin_id,
                        DigitalTwinBenchmarkExecution.status == "cancelling",
                        DigitalTwinBenchmarkExecution.worker_id == claim.worker_id,
                        DigitalTwinBenchmarkExecution.lease_token
                        == claim.lease_token,
                        DigitalTwinBenchmarkExecution.attempt_count
                        == claim.attempt_count,
                        DigitalTwinBenchmarkExecution.lease_expires_at
                        > func.now(),
                    )
                    .values(
                        status="cancelled",
                        completed_at=func.now(),
                        worker_id=None,
                        lease_token=None,
                        lease_expires_at=None,
                        updated_at=func.now(),
                    )
                )
                if result.rowcount != 1:
                    raise BenchmarkLeaseLostError
                requester_id = await session.scalar(
                    select(DigitalTwinBenchmarkExecution.requested_by_user_id).where(
                        DigitalTwinBenchmarkExecution.id == claim.execution_id
                    )
                )
                record_audit_event(
                    session,
                    event_type="digital_twin.benchmark_cancelled",
                    actor_kind="system",
                    target_user_id=requester_id,
                    event_data={"execution_id": str(claim.execution_id)},
                )
                simulation_run_id = await session.scalar(
                    select(DigitalTwinBenchmarkExecution.simulation_run_id).where(
                        DigitalTwinBenchmarkExecution.id == claim.execution_id
                    )
                )
                if simulation_run_id is not None:
                    await refresh_simulation_for_execution(
                        session, simulation_run_id
                    )


def build_runner_command(
    container_name: str,
    image_digest: str,
    profile_id: str,
    operation_key: str,
    *,
    execution_id: UUID,
    lease_token: UUID,
) -> list[str]:
    profile = get_benchmark_profile(profile_id)
    expected_container_name = (
        f"pqc-bench-{execution_id.hex[:20]}-{lease_token.hex}-{operation_key}"
    )
    if (
        profile is None
        or operation_key not in {operation.key for operation in profile.operations}
        or container_name != expected_container_name
        or re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest) is None
    ):
        raise ValueError("Invalid trusted benchmark runner configuration")
    return [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--label",
        f"pqcguard.execution_id={execution_id.hex}",
        "--label",
        f"pqcguard.lease_token={lease_token.hex}",
        "--pull=never",
        "--network",
        "none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        str(RUNNER_LIMITS["pids"]),
        "--memory",
        str(RUNNER_LIMITS["memory"]),
        "--memory-swap",
        str(RUNNER_LIMITS["memory_swap"]),
        "--cpus",
        str(RUNNER_LIMITS["cpus"]),
        "--user",
        "10001:10001",
        "--tmpfs",
        f"/tmp:rw,noexec,nosuid,nodev,size={RUNNER_LIMITS['tmpfs_bytes']}",
        "--log-driver",
        "none",
        image_digest,
        profile_id,
        operation_key,
    ]


def _claimable_execution_condition(
    execution: DigitalTwinBenchmarkExecution,
) -> ColumnElement[bool]:
    conditions: list[ColumnElement[bool]] = [
        DigitalTwinBenchmarkExecution.id == execution.id,
        DigitalTwinBenchmarkExecution.status == execution.status,
        DigitalTwinBenchmarkExecution.attempt_count == execution.attempt_count,
    ]
    if execution.status == "queued":
        conditions.append(DigitalTwinBenchmarkExecution.lease_token.is_(None))
    else:
        if execution.lease_token is None:
            conditions.append(DigitalTwinBenchmarkExecution.lease_token.is_(None))
        else:
            conditions.append(
                DigitalTwinBenchmarkExecution.lease_token == execution.lease_token
            )
        conditions.append(
            or_(
                DigitalTwinBenchmarkExecution.lease_expires_at.is_(None),
                DigitalTwinBenchmarkExecution.lease_expires_at <= func.now(),
            )
        )
    return and_(*conditions)


async def _bounded_docker_command(
    command: list[str],
    *,
    timeout_seconds: int,
) -> tuple[int, bytes]:
    process = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    output = bytearray()
    deadline = asyncio.get_running_loop().time() + timeout_seconds
    while True:
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            process.kill()
            await process.wait()
            raise BenchmarkRunnerError("runner_image_unavailable")
        try:
            chunk = await asyncio.wait_for(
                process.stdout.read(4096),
                timeout=min(1.0, remaining),
            )
        except asyncio.TimeoutError:
            continue
        if not chunk:
            break
        output.extend(chunk)
        if len(output) > MAX_CAPTURED_OUTPUT_BYTES:
            process.kill()
            await process.wait()
            raise BenchmarkRunnerError("runner_output_limit_exceeded")
    return await process.wait(), bytes(output)


def _runner_error_code(output: bytes) -> BenchmarkRunnerError:
    try:
        payload = json.loads(output.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return BenchmarkRunnerError("runner_output_invalid")
    if isinstance(payload, dict):
        error_code = payload.get("error_code")
        if error_code == "output_limit_exceeded":
            return BenchmarkRunnerError("runner_output_limit_exceeded")
        if error_code == "benchmark_operation_failed":
            return BenchmarkRunnerError("benchmark_operation_failed")
    return BenchmarkRunnerError("runner_output_invalid")


def _validate_runner_result(
    result: dict[str, object],
    *,
    profile: BenchmarkProfile,
    operation_key: str,
) -> dict[str, object]:
    if result.get("profile_id") != profile.id:
        raise BenchmarkRunnerError("runner_profile_mismatch")
    if result.get("profile_version") != "1.0":
        raise BenchmarkRunnerError("runner_profile_mismatch")
    if result.get("operation_key") != operation_key:
        raise BenchmarkRunnerError("runner_operation_mismatch")
    metrics = result.get("metrics")
    environment = result.get("environment")
    if not isinstance(metrics, dict) or not isinstance(environment, dict):
        raise BenchmarkRunnerError("runner_output_invalid")
    if metrics.get("algorithm") != profile.algorithm:
        raise BenchmarkRunnerError("runner_output_invalid")
    try:
        validated_metrics = BenchmarkMetrics.model_validate(metrics).model_dump(
            mode="json"
        )
    except Exception as error:
        raise BenchmarkRunnerError("runner_output_invalid") from error
    return {
        "operation_key": operation_key,
        "metrics": {**validated_metrics, "algorithm": metrics.get("algorithm")},
        "environment": _sanitize_environment(environment),
    }


def _sanitize_environment(environment: dict[str, object]) -> dict[str, object]:
    allowed = {
        "python_version",
        "cryptography_version",
        "pqcrypto_version",
        "cryptography_openssl_version",
        "python_ssl_openssl_version",
        "platform",
        "machine",
        "effective_uid",
        "network_interfaces",
        "root_filesystem_writable",
        "cgroup_limits",
        "process_peak_memory_bytes",
        "peak_memory_method",
    }
    return {key: value for key, value in environment.items() if key in allowed}


async def _remove_container_if_present(container_name: str) -> None:
    process = await asyncio.create_subprocess_exec(
        "docker",
        "container",
        "ls",
        "--all",
        "--quiet",
        "--filter",
        f"name=^{container_name}$",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    output, _ = await asyncio.wait_for(process.communicate(), timeout=10)
    if process.returncode != 0:
        raise BenchmarkRunnerError("runner_cleanup_failed")
    container_ids = output.decode("ascii", errors="ignore").splitlines()
    for container_id in container_ids:
        if re.fullmatch(r"[0-9a-f]{12,64}", container_id) is None:
            raise BenchmarkRunnerError("runner_cleanup_failed")
        remove = await asyncio.create_subprocess_exec(
            "docker",
            "container",
            "rm",
            "--force",
            container_id,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(remove.wait(), timeout=10)
        except asyncio.TimeoutError as error:
            remove.kill()
            await remove.wait()
            raise BenchmarkRunnerError("runner_cleanup_failed") from error
        if remove.returncode != 0:
            raise BenchmarkRunnerError("runner_cleanup_failed")


async def _remove_execution_containers(execution_id: UUID) -> None:
    process = await asyncio.create_subprocess_exec(
        "docker",
        "container",
        "ls",
        "--all",
        "--quiet",
        "--filter",
        f"label=pqcguard.execution_id={execution_id.hex}",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    output, _ = await asyncio.wait_for(process.communicate(), timeout=10)
    if process.returncode != 0:
        raise BenchmarkRunnerError("runner_cleanup_failed")
    container_ids = output.decode("ascii", errors="ignore").splitlines()
    for container_id in container_ids:
        if re.fullmatch(r"[0-9a-f]{12,64}", container_id) is None:
            raise BenchmarkRunnerError("runner_cleanup_failed")
        remove = await asyncio.create_subprocess_exec(
            "docker",
            "container",
            "rm",
            "--force",
            container_id,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(remove.wait(), timeout=10)
        except asyncio.TimeoutError as error:
            remove.kill()
            await remove.wait()
            raise BenchmarkRunnerError("runner_cleanup_failed") from error
        if remove.returncode != 0:
            raise BenchmarkRunnerError("runner_cleanup_failed")


async def _stop_container(container_name: str) -> None:
    process = await asyncio.create_subprocess_exec(
        "docker",
        "container",
        "stop",
        "--time",
        "2",
        container_name,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        await asyncio.wait_for(process.wait(), timeout=8)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        raise BenchmarkRunnerError("runner_cleanup_failed")


async def _run_supervisor() -> None:
    settings = BenchmarkSupervisorSettings()
    engine = create_database_engine(settings)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    supervisor = BenchmarkSupervisor(session_factory, settings)
    logger.info("Starting Digital Twin benchmark supervisor")
    try:
        await supervisor.run_forever()
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(_run_supervisor())
