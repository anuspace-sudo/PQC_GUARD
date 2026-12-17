import hashlib
import json
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import PurePosixPath
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.assessment import AssessmentObservation, AssessmentRun
from app.models.digital_twin import (
    DigitalTwin,
    DigitalTwinComponent,
    DigitalTwinDependency,
    DigitalTwinInput,
)
from app.models.identity import User
from app.models.website import Website
from app.schemas.cbom import CBOMComponent
from app.schemas.digital_twin import DigitalTwinResponse
from app.services.audit import record_audit_event
from app.services.cbom.generator import build_cbom
from app.services.digital_twin.inputs import ParsedSourceArchive

SOURCE_AUTHORIZATION_POLICY_VERSION = "application-input-v1"

TWIN_LIMITATIONS = [
    "This Twin is a focused, partial inventory, not a replica of the website.",
    "TLS components describe only observations from the completed TLS assessment.",
    "Source files are never executed; their presence alone does not establish cryptographic usage.",
    "Only direct dependencies explicitly declared in supported manifests are represented.",
    "Uploaded bytes are discarded after parsing; only input metadata and the evidence-backed graph are retained.",
]


class DigitalTwinNotFoundError(LookupError):
    pass


class DigitalTwinNotEligibleError(RuntimeError):
    pass


class DigitalTwinAlreadyExistsError(RuntimeError):
    pass


def _component_key(*parts: str) -> str:
    encoded = json.dumps(parts, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


def _cbom_component_row(
    twin_id: UUID,
    component: CBOMComponent,
) -> DigitalTwinComponent:
    evidence = [
        {
            "observation_id": str(reference.observation_id),
            "observation_type": reference.observation_type,
            "evidence_sha256": reference.evidence_sha256,
            "verification_status": reference.verification_status,
        }
        for reference in component.evidence
    ]
    return DigitalTwinComponent(
        id=uuid4(),
        twin_id=twin_id,
        component_key=_component_key("cbom", component.bom_ref),
        component_type="cryptographic",
        name=component.name,
        algorithm=component.algorithm,
        algorithm_family=component.algorithm_family,
        cryptographic_role=component.cryptographic_role,
        public_key_algorithm=component.public_key_algorithm,
        key_size_bits=component.key_size_bits,
        signature_algorithm=component.signature_algorithm,
        tls_version=component.tls_version,
        cipher_suite=component.cipher_suite,
        certificate_details=component.certificate_details,
        version_constraint=None,
        confidence=Decimal(str(component.confidence)),
        verification_status=component.verification_status,
        source_kind="assessment_cbom",
        source_ref=component.bom_ref,
        evidence={"observations": evidence},
    )


async def _authorized_assessment(
    session: AsyncSession,
    assessment_id: UUID,
    requester_id: UUID,
    *,
    lock: bool,
) -> tuple[AssessmentRun, Website, User] | None:
    statement = (
        select(AssessmentRun, Website, User)
        .join(Website, Website.id == AssessmentRun.website_id)
        .join(User, User.id == AssessmentRun.requested_by_user_id)
        .where(
            AssessmentRun.id == assessment_id,
            AssessmentRun.requested_by_user_id == requester_id,
            AssessmentRun.scope == "tls",
            Website.owner_user_id == requester_id,
            Website.verified_at.is_not(None),
            User.status == "active",
        )
    )
    if lock:
        statement = statement.with_for_update()
    row = (await session.execute(statement)).one_or_none()
    return row


async def create_digital_twin(
    session: AsyncSession,
    assessment_id: UUID,
    requester_id: UUID,
    source_authorization_confirmed: bool,
) -> UUID:
    if source_authorization_confirmed is not True:
        raise DigitalTwinNotEligibleError

    row = await _authorized_assessment(
        session, assessment_id, requester_id, lock=True
    )
    if row is None:
        raise DigitalTwinNotFoundError
    assessment, _, _ = row
    if (
        assessment.status != "completed"
        or assessment.completed_at is None
        or assessment.authorization_confirmed_at is None
        or not assessment.authorization_policy_version
    ):
        raise DigitalTwinNotEligibleError

    existing = await session.scalar(
        select(DigitalTwin).where(DigitalTwin.assessment_id == assessment.id)
    )
    if existing is not None:
        raise DigitalTwinAlreadyExistsError

    observations = list(
        (
            await session.scalars(
                select(AssessmentObservation)
                .where(AssessmentObservation.assessment_id == assessment.id)
                .order_by(
                    AssessmentObservation.observed_at,
                    AssessmentObservation.id,
                )
            )
        ).all()
    )
    if not observations:
        raise DigitalTwinNotEligibleError

    twin_id = uuid4()
    twin = DigitalTwin(
        id=twin_id,
        assessment_id=assessment.id,
        created_by_user_id=requester_id,
        status="partial",
        version=1,
        source_authorization_confirmed_at=datetime.now(timezone.utc),
        source_authorization_policy_version=SOURCE_AUTHORIZATION_POLICY_VERSION,
    )
    session.add(twin)
    cbom = build_cbom(assessment.id, observations)
    session.add_all(
        _cbom_component_row(twin_id, component)
        for component in cbom.components
    )
    await session.flush()
    record_audit_event(
        session,
        event_type="digital_twin.created",
        actor_kind="user",
        actor_user_id=requester_id,
        target_user_id=requester_id,
        event_data={
            "twin_id": str(twin_id),
            "assessment_id": str(assessment.id),
            "version": "1",
        },
    )
    await session.commit()
    return twin_id


async def assert_twin_access(
    session: AsyncSession,
    twin_id: UUID,
    requester_id: UUID,
) -> None:
    twin = await session.scalar(
        select(DigitalTwin.id)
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
    if twin is None:
        raise DigitalTwinNotFoundError


async def add_source_archive(
    session: AsyncSession,
    twin_id: UUID,
    requester_id: UUID,
    parsed: ParsedSourceArchive,
) -> None:
    twin = await session.scalar(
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
        .with_for_update()
    )
    if twin is None:
        raise DigitalTwinNotFoundError
    if (
        not twin.source_authorization_policy_version
        or twin.created_by_user_id != requester_id
    ):
        raise DigitalTwinNotFoundError

    duplicate = await session.scalar(
        select(DigitalTwinInput.id).where(
            DigitalTwinInput.twin_id == twin.id,
            DigitalTwinInput.content_sha256 == parsed.content_sha256,
        )
    )
    if duplicate is not None:
        raise DigitalTwinAlreadyExistsError

    input_id = uuid4()
    input_record = DigitalTwinInput(
        id=input_id,
        twin_id=twin.id,
        filename=parsed.filename,
        input_format="zip",
        content_sha256=parsed.content_sha256,
        size_bytes=parsed.size_bytes,
        file_count=len(parsed.files),
        manifest_count=parsed.manifest_count,
    )
    session.add(input_record)
    await session.flush()

    components_by_path: dict[str, DigitalTwinComponent] = {}
    new_components: list[DigitalTwinComponent] = []
    for source_file in parsed.files:
        component = DigitalTwinComponent(
            id=uuid4(),
            twin_id=twin.id,
            component_key=_component_key(
                "input",
                str(input_id),
                source_file.path,
                source_file.sha256,
            ),
            component_type=source_file.component_type,
            name=PurePosixPath(source_file.path).name,
            version_constraint=None,
            algorithm=None,
            algorithm_family=None,
            cryptographic_role=None,
            public_key_algorithm=None,
            key_size_bits=None,
            signature_algorithm=None,
            tls_version=None,
            cipher_suite=None,
            certificate_details=None,
            confidence=Decimal("1.000"),
            verification_status="observed",
            source_kind="source_input",
            source_ref=source_file.path,
            evidence={
                "input_id": str(input_id),
                "file_sha256": source_file.sha256,
                "size_bytes": str(source_file.size_bytes),
            },
        )
        components_by_path[source_file.path] = component
        new_components.append(component)

    dependency_components: dict[str, DigitalTwinComponent] = {}
    new_dependencies: list[DigitalTwinDependency] = []
    seen_relationships: set[tuple[UUID, UUID]] = set()
    for declaration in parsed.dependencies:
        source_component = components_by_path[declaration.manifest_path]
        dependency_key = _component_key(
            "dependency",
            str(input_id),
            declaration.ecosystem,
            declaration.name.lower(),
            declaration.version_constraint or "",
        )
        target_component = dependency_components.get(dependency_key)
        if target_component is None:
            target_component = DigitalTwinComponent(
                id=uuid4(),
                twin_id=twin.id,
                component_key=dependency_key,
                component_type="software_dependency",
                name=declaration.name,
                version_constraint=declaration.version_constraint,
                algorithm=None,
                algorithm_family=None,
                cryptographic_role=None,
                public_key_algorithm=None,
                key_size_bits=None,
                signature_algorithm=None,
                tls_version=None,
                cipher_suite=None,
                certificate_details=None,
                confidence=Decimal("1.000"),
                verification_status="observed",
                source_kind="source_input",
                source_ref=declaration.manifest_path,
                evidence={
                    "input_id": str(input_id),
                    "ecosystem": declaration.ecosystem,
                    "manifest_path": declaration.manifest_path,
                    "project_name": declaration.project_name or "",
                },
            )
            dependency_components[dependency_key] = target_component
        relationship = (source_component.id, target_component.id)
        if relationship not in seen_relationships:
            new_dependencies.append(
                DigitalTwinDependency(
                    twin_id=twin.id,
                    source_component_id=source_component.id,
                    target_component_id=target_component.id,
                    relationship_type="declared_dependency",
                    confidence=Decimal("1.000"),
                    evidence={
                        "input_id": str(input_id),
                        "manifest_path": declaration.manifest_path,
                        "ecosystem": declaration.ecosystem,
                    },
                )
            )
            seen_relationships.add(relationship)

    session.add_all([*new_components, *dependency_components.values()])
    await session.flush()
    session.add_all(new_dependencies)
    twin.version += 1
    twin.status = "partial"
    await session.flush()
    record_audit_event(
        session,
        event_type="digital_twin.input_added",
        actor_kind="user",
        actor_user_id=requester_id,
        target_user_id=requester_id,
        event_data={
            "twin_id": str(twin.id),
            "input_id": str(input_id),
            "size_bytes": str(parsed.size_bytes),
            "file_count": str(len(parsed.files)),
            "manifest_count": str(parsed.manifest_count),
        },
    )
    await session.commit()


async def get_digital_twin(
    session: AsyncSession,
    twin_id: UUID,
    requester_id: UUID,
) -> DigitalTwinResponse:
    twin = await session.scalar(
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
    if twin is None:
        raise DigitalTwinNotFoundError

    inputs = list(
        (
            await session.scalars(
                select(DigitalTwinInput)
                .where(DigitalTwinInput.twin_id == twin.id)
                .order_by(DigitalTwinInput.created_at, DigitalTwinInput.id)
            )
        ).all()
    )
    components = list(
        (
            await session.scalars(
                select(DigitalTwinComponent)
                .where(DigitalTwinComponent.twin_id == twin.id)
                .order_by(DigitalTwinComponent.component_type, DigitalTwinComponent.name)
            )
        ).all()
    )
    dependencies = list(
        (
            await session.scalars(
                select(DigitalTwinDependency)
                .where(DigitalTwinDependency.twin_id == twin.id)
                .order_by(
                    DigitalTwinDependency.source_component_id,
                    DigitalTwinDependency.target_component_id,
                )
            )
        ).all()
    )
    return DigitalTwinResponse(
        id=twin.id,
        assessment_id=twin.assessment_id,
        status=twin.status,
        version=twin.version,
        source_authorization_policy_version=(
            twin.source_authorization_policy_version
        ),
        created_at=twin.created_at,
        updated_at=twin.updated_at,
        limitations=TWIN_LIMITATIONS,
        inputs=inputs,
        components=components,
        dependencies=dependencies,
    )
