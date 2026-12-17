import asyncio
import asyncio
import ipaddress
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.local_lab import LocalLabAssessment, LocalLabTarget
from app.models.identity import User
from app.services.audit import record_audit_event

JUICE_SHOP_PORT = 3000
JUICE_SHOP_TYPE = "juice_shop"
_LIMITATIONS = [
    "This local lab check performs one bounded HTTP GET request to the configured Juice Shop service.",
    "Response headers are size-limited; the response body is not read or stored.",
    "HTTPS and TLS are not assessed because the configured service uses HTTP.",
    "Cryptographic inventory, vulnerability scanning, and PQC compatibility are not performed.",
]


class LocalLabAuthorizationRequiredError(ValueError):
    pass


class LocalLabTargetConflictError(ValueError):
    pass


class LocalLabTargetNotFoundError(LookupError):
    pass


@dataclass(frozen=True)
class LocalLabProbeResult:
    status: str
    result: dict[str, object]
    failure_code: str | None


class LocalLabInspector:
    def __init__(
        self,
        settings: Settings,
        connector: Callable[
            ...,
            Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]],
        ] = asyncio.open_connection,
    ) -> None:
        self._settings = settings
        self._connector = connector

    async def inspect(self) -> LocalLabProbeResult:
        address = ipaddress.IPv4Address(
            self._settings.local_lab_juice_shop_address
        )
        network = ipaddress.IPv4Network(
            self._settings.local_lab_network_subnet,
            strict=True,
        )
        if address not in network:
            raise RuntimeError("Configured local lab address is outside its network")

        timeout = self._settings.local_lab_timeout_seconds
        deadline = asyncio.get_running_loop().time() + timeout
        writer: asyncio.StreamWriter | None = None

        async def bounded(awaitable):
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise TimeoutError
            return await asyncio.wait_for(awaitable, timeout=remaining)

        try:
            reader, writer = await bounded(
                self._connector(
                    str(address),
                    JUICE_SHOP_PORT,
                    limit=self._settings.local_lab_max_response_header_bytes,
                )
            )
            writer.write(
                b"GET / HTTP/1.1\r\n"
                b"Host: juice-shop\r\n"
                b"Accept: text/html\r\n"
                b"User-Agent: PQC-Guard-Local-Lab/1.0\r\n"
                b"Connection: close\r\n\r\n"
            )
            await bounded(writer.drain())
            header_block = await bounded(reader.readuntil(b"\r\n\r\n"))
            status_code, header_names = self._parse_headers(header_block)
        except TimeoutError:
            return self._failed(
                "target_timeout",
                connectivity="reachable" if writer is not None else "unreachable",
            )
        except asyncio.LimitOverrunError:
            return self._failed(
                "response_headers_too_large",
                connectivity="reachable",
            )
        except (asyncio.IncompleteReadError, ValueError):
            return self._failed(
                "invalid_http_response",
                connectivity="reachable" if writer is not None else "unreachable",
            )
        except OSError:
            return self._failed(
                "target_unreachable",
                connectivity="reachable" if writer is not None else "unreachable",
            )
        finally:
            if writer is not None:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.1)
                except (ConnectionError, OSError, TimeoutError):
                    pass

        result: dict[str, object] = {
            "target_label": "OWASP Juice Shop",
            "protocol": "http",
            "connectivity": "reachable",
            "http_status_code": status_code,
            "response_header_bytes_observed": len(header_block),
            "response_body_read": False,
            "redirect_observed": 300 <= status_code < 400,
            "security_headers": {
                header: "present" if header in header_names else "missing"
                for header in (
                    "content-security-policy",
                    "referrer-policy",
                    "x-content-type-options",
                    "x-frame-options",
                )
            },
            "tls_assessment": "not_assessed",
            "cryptographic_inventory": "not_performed",
            "pqc_compatibility": "not_assessed",
            "limitations": _LIMITATIONS,
        }
        return LocalLabProbeResult("completed", result, None)

    @staticmethod
    def _failed(
        failure_code: str,
        *,
        connectivity: Literal["reachable", "unreachable"],
    ) -> LocalLabProbeResult:
        result: dict[str, object] = {
            "target_label": "OWASP Juice Shop",
            "protocol": "http",
            "connectivity": connectivity,
            "http_status_code": None,
            "response_header_bytes_observed": 0,
            "response_body_read": False,
            "redirect_observed": False,
            "security_headers": {
                header: "not_observed"
                for header in (
                    "content-security-policy",
                    "referrer-policy",
                    "x-content-type-options",
                    "x-frame-options",
                )
            },
            "tls_assessment": "not_assessed",
            "cryptographic_inventory": "not_performed",
            "pqc_compatibility": "not_assessed",
            "limitations": _LIMITATIONS,
        }
        return LocalLabProbeResult("failed", result, failure_code)

    @staticmethod
    def _parse_headers(header_block: bytes) -> tuple[int, set[str]]:
        if not header_block.endswith(b"\r\n\r\n"):
            raise ValueError("Incomplete HTTP response headers")
        lines = header_block[:-4].split(b"\r\n")
        status_parts = lines[0].split(b" ", 2)
        if (
            len(status_parts) < 2
            or status_parts[0] not in {b"HTTP/1.0", b"HTTP/1.1"}
            or not status_parts[1].isdigit()
        ):
            raise ValueError("Invalid HTTP status line")
        status_code = int(status_parts[1])
        if status_code < 100 or status_code > 599:
            raise ValueError("Invalid HTTP status code")
        header_names: set[str] = set()
        for line in lines[1:]:
            if not line or line[:1] in (b" ", b"\t"):
                raise ValueError("Invalid HTTP response header")
            name, separator, _ = line.partition(b":")
            if not separator or not name:
                raise ValueError("Invalid HTTP response header")
            header_names.add(name.decode("ascii").lower())
        return status_code, header_names


class LocalLabAssessmentService:
    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._session = session
        self._settings = settings

    async def register_target(
        self,
        administrator: User,
        target_type: str,
        authorization_confirmed: bool,
        request_id: str | None,
    ) -> LocalLabTarget:
        if target_type != JUICE_SHOP_TYPE or authorization_confirmed is not True:
            raise LocalLabAuthorizationRequiredError
        target = LocalLabTarget(
            target_type=JUICE_SHOP_TYPE,
            label="OWASP Juice Shop",
            registered_by_user_id=administrator.id,
            authorization_confirmed_at=datetime.now(timezone.utc),
        )
        self._session.add(target)
        try:
            await self._session.flush()
        except IntegrityError as exc:
            await self._session.rollback()
            raise LocalLabTargetConflictError from exc
        record_audit_event(
            self._session,
            event_type="local_lab.target_registered",
            actor_kind="user",
            actor_user_id=administrator.id,
            target_user_id=administrator.id,
            request_id=request_id,
            event_data={
                "target_id": str(target.id),
                "target_type": JUICE_SHOP_TYPE,
                "authorization_confirmed": "true",
            },
        )
        await self._session.commit()
        return target

    async def list_targets(self, administrator_id: UUID) -> list[LocalLabTarget]:
        targets = await self._session.scalars(
            select(LocalLabTarget)
            .where(LocalLabTarget.registered_by_user_id == administrator_id)
            .order_by(LocalLabTarget.created_at.desc())
        )
        return list(targets.all())

    async def create_assessment(
        self,
        administrator: User,
        target_id: UUID,
        authorization_confirmed: bool,
        request_id: str | None,
    ) -> LocalLabAssessment:
        if authorization_confirmed is not True:
            raise LocalLabAuthorizationRequiredError
        target = await self._session.scalar(
            select(LocalLabTarget).where(
                LocalLabTarget.id == target_id,
                LocalLabTarget.registered_by_user_id == administrator.id,
                LocalLabTarget.target_type == JUICE_SHOP_TYPE,
            )
        )
        if target is None:
            raise LocalLabTargetNotFoundError

        assessment = LocalLabAssessment(
            target_id=target.id,
            requested_by_user_id=administrator.id,
            authorization_confirmed_at=datetime.now(timezone.utc),
            status="running",
        )
        self._session.add(assessment)
        await self._session.flush()
        record_audit_event(
            self._session,
            event_type="local_lab.assessment_requested",
            actor_kind="user",
            actor_user_id=administrator.id,
            target_user_id=administrator.id,
            request_id=request_id,
            event_data={
                "assessment_id": str(assessment.id),
                "target_id": str(target.id),
                "target_type": JUICE_SHOP_TYPE,
                "authorization_confirmed": "true",
            },
        )
        await self._session.commit()

        probe = await LocalLabInspector(self._settings).inspect()
        assessment = await self._session.scalar(
            select(LocalLabAssessment)
            .where(
                LocalLabAssessment.id == assessment.id,
                LocalLabAssessment.requested_by_user_id == administrator.id,
            )
            .with_for_update()
        )
        if assessment is None:
            raise LocalLabTargetNotFoundError
        assessment.status = probe.status
        assessment.result = probe.result
        assessment.failure_code = probe.failure_code
        assessment.completed_at = datetime.now(timezone.utc)
        record_audit_event(
            self._session,
            event_type=(
                "local_lab.assessment_completed"
                if probe.status == "completed"
                else "local_lab.assessment_failed"
            ),
            actor_kind="user",
            actor_user_id=administrator.id,
            target_user_id=administrator.id,
            request_id=request_id,
            event_data={
                "assessment_id": str(assessment.id),
                "target_id": str(target.id),
                "status": probe.status,
                **(
                    {"failure_code": probe.failure_code}
                    if probe.failure_code is not None
                    else {}
                ),
            },
        )
        await self._session.commit()
        return assessment

    async def list_assessments(
        self, administrator_id: UUID, *, limit: int, offset: int
    ) -> list[LocalLabAssessment]:
        assessments = await self._session.scalars(
            select(LocalLabAssessment)
            .where(
                LocalLabAssessment.requested_by_user_id == administrator_id
            )
            .order_by(LocalLabAssessment.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(assessments.all())

    async def get_assessment(
        self, administrator_id: UUID, assessment_id: UUID
    ) -> LocalLabAssessment:
        assessment = await self._session.scalar(
            select(LocalLabAssessment).where(
                LocalLabAssessment.id == assessment_id,
                LocalLabAssessment.requested_by_user_id == administrator_id,
            )
        )
        if assessment is None:
            raise LocalLabTargetNotFoundError
        return assessment
