import hashlib
import json
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.assessment import AssessmentRun
from app.models.digital_twin import (
    DigitalTwin,
    DigitalTwinComponent,
    DigitalTwinPqcImpactReport,
    DigitalTwinPqcMigrationPackage,
    DigitalTwinPqcMigrationRecommendation,
    DigitalTwinPqcSimulationRun,
)
from app.models.identity import User
from app.models.website import Website
from app.schemas.digital_twin import (
    PqcMigrationPackageChangeItem,
    PqcMigrationPackageResponse,
)
from app.services.audit import record_audit_event
from app.services.digital_twin.service import DigitalTwinNotFoundError

MIGRATION_PACKAGE_VERSION = "1.0"
MIGRATION_APPROVAL_POLICY_VERSION = "pqc-migration-package-v1"
MAX_MANIFEST_BYTES = 32_768


async def create_migration_package(
    session: AsyncSession,
    twin_id: UUID,
    simulation_id: UUID,
    requester_id: UUID,
    recommendation_ids: list[UUID],
    approval_confirmed: bool,
) -> PqcMigrationPackageResponse:
    if approval_confirmed is not True:
        raise PermissionError("Explicit owner approval is required")
    if not recommendation_ids or len(recommendation_ids) > 64:
        raise ValueError("Select between one and 64 recommendations")
    if len(set(recommendation_ids)) != len(recommendation_ids):
        raise ValueError("Recommendation identifiers must be unique")

    simulation = await _authorized_simulation(
        session, twin_id, simulation_id, requester_id, lock=True
    )
    if simulation is None:
        raise DigitalTwinNotFoundError
    if simulation.status not in {"completed", "partial"}:
        raise MigrationPackageNotReadyError

    impact_report = await session.scalar(
        select(DigitalTwinPqcImpactReport).where(
            DigitalTwinPqcImpactReport.simulation_run_id == simulation.id,
            DigitalTwinPqcImpactReport.twin_id == twin_id,
        )
    )
    if impact_report is None:
        raise MigrationPackageNotReadyError

    recommendations = list(
        (
            await session.scalars(
                select(DigitalTwinPqcMigrationRecommendation)
                .where(
                    DigitalTwinPqcMigrationRecommendation.simulation_run_id
                    == simulation_id,
                    DigitalTwinPqcMigrationRecommendation.twin_id == twin_id,
                    DigitalTwinPqcMigrationRecommendation.id.in_(
                        recommendation_ids
                    ),
                )
                .order_by(DigitalTwinPqcMigrationRecommendation.id)
            )
        ).all()
    )
    if len(recommendations) != len(recommendation_ids):
        raise MigrationRecommendationUnavailableError

    components = {
        component.id: component
        for component in (
            await session.scalars(
                select(DigitalTwinComponent).where(
                    DigitalTwinComponent.twin_id == twin_id,
                    DigitalTwinComponent.id.in_(
                        [
                            recommendation.component_id
                            for recommendation in recommendations
                            if recommendation.component_id is not None
                        ]
                    ),
                )
            )
        ).all()
    }
    change_set = _build_change_set(recommendations, components)
    if len({item.component_id for item in change_set}) != len(change_set):
        raise ConflictingMigrationRecommendationsError

    evidence_snapshot = {
        "simulation_status": simulation.status,
        "impact_report_version": impact_report.report_version,
        "impact_findings": impact_report.findings,
        "limitation": (
            "This is an approved recommendation package, not an executable "
            "deployment plan. No customer configuration or source was retained."
        ),
    }
    manifest = {
        "package_version": MIGRATION_PACKAGE_VERSION,
        "twin_id": str(twin_id),
        "simulation_id": str(simulation_id),
        "source_twin_version": simulation.source_twin_version,
        "simulation_profile_version": simulation.profile_version,
        "change_set": [
            item.model_dump(mode="json") for item in change_set
        ],
        "evidence_snapshot": evidence_snapshot,
        "execution_status": "not_configured",
    }
    encoded_manifest = json.dumps(
        manifest,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    if len(encoded_manifest) > MAX_MANIFEST_BYTES:
        raise MigrationPackageTooLargeError
    manifest_sha256 = hashlib.sha256(encoded_manifest).hexdigest()

    existing = await session.scalar(
        select(DigitalTwinPqcMigrationPackage).where(
            DigitalTwinPqcMigrationPackage.twin_id == twin_id,
            DigitalTwinPqcMigrationPackage.simulation_run_id == simulation_id,
            DigitalTwinPqcMigrationPackage.manifest_sha256 == manifest_sha256,
        )
    )
    if existing is not None:
        response = PqcMigrationPackageResponse.model_validate(existing)
        await session.rollback()
        return response

    package = DigitalTwinPqcMigrationPackage(
        id=uuid4(),
        twin_id=twin_id,
        simulation_run_id=simulation_id,
        approved_by_user_id=requester_id,
        source_twin_version=simulation.source_twin_version,
        simulation_profile_version=simulation.profile_version,
        package_version=MIGRATION_PACKAGE_VERSION,
        approval_policy_version=MIGRATION_APPROVAL_POLICY_VERSION,
        change_set=[item.model_dump(mode="json") for item in change_set],
        evidence_snapshot=evidence_snapshot,
        manifest_sha256=manifest_sha256,
    )
    session.add(package)
    await session.flush()
    record_audit_event(
        session,
        event_type="digital_twin.pqc_migration_package_approved",
        actor_kind="user",
        actor_user_id=requester_id,
        target_user_id=requester_id,
        event_data={
            "package_id": str(package.id),
            "twin_id": str(twin_id),
            "simulation_id": str(simulation_id),
            "change_count": str(len(change_set)),
            "manifest_sha256": manifest_sha256,
            "execution_status": "not_configured",
        },
    )
    await session.commit()
    await session.refresh(package)
    return PqcMigrationPackageResponse.model_validate(package)


async def list_migration_packages(
    session: AsyncSession,
    twin_id: UUID,
    requester_id: UUID,
) -> list[PqcMigrationPackageResponse]:
    if await _authorized_twin(session, twin_id, requester_id) is None:
        raise DigitalTwinNotFoundError
    packages = list(
        (
            await session.scalars(
                select(DigitalTwinPqcMigrationPackage)
                .where(
                    DigitalTwinPqcMigrationPackage.twin_id == twin_id,
                    DigitalTwinPqcMigrationPackage.approved_by_user_id
                    == requester_id,
                )
                .order_by(DigitalTwinPqcMigrationPackage.approved_at.desc())
            )
        ).all()
    )
    return [
        PqcMigrationPackageResponse.model_validate(package)
        for package in packages
    ]


async def get_migration_package(
    session: AsyncSession,
    twin_id: UUID,
    package_id: UUID,
    requester_id: UUID,
) -> PqcMigrationPackageResponse:
    if await _authorized_twin(session, twin_id, requester_id) is None:
        raise DigitalTwinNotFoundError
    package = await session.scalar(
        select(DigitalTwinPqcMigrationPackage).where(
            DigitalTwinPqcMigrationPackage.id == package_id,
            DigitalTwinPqcMigrationPackage.twin_id == twin_id,
            DigitalTwinPqcMigrationPackage.approved_by_user_id == requester_id,
        )
    )
    if package is None:
        raise DigitalTwinNotFoundError
    return PqcMigrationPackageResponse.model_validate(package)


async def _authorized_simulation(
    session: AsyncSession,
    twin_id: UUID,
    simulation_id: UUID,
    requester_id: UUID,
    *,
    lock: bool = False,
) -> DigitalTwinPqcSimulationRun | None:
    statement = (
        select(DigitalTwinPqcSimulationRun)
        .join(DigitalTwin, DigitalTwin.id == DigitalTwinPqcSimulationRun.twin_id)
        .join(AssessmentRun, AssessmentRun.id == DigitalTwin.assessment_id)
        .join(Website, Website.id == AssessmentRun.website_id)
        .join(User, User.id == AssessmentRun.requested_by_user_id)
        .where(
            DigitalTwin.id == twin_id,
            DigitalTwinPqcSimulationRun.id == simulation_id,
            DigitalTwinPqcSimulationRun.twin_id == twin_id,
            DigitalTwinPqcSimulationRun.requested_by_user_id == requester_id,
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
        statement = statement.with_for_update(
            of=(
                DigitalTwin,
                AssessmentRun,
                Website,
                User,
                DigitalTwinPqcSimulationRun,
            )
        )
    return await session.scalar(statement)


async def _authorized_twin(
    session: AsyncSession,
    twin_id: UUID,
    requester_id: UUID,
) -> DigitalTwin | None:
    return await session.scalar(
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


def _build_change_set(
    recommendations: list[DigitalTwinPqcMigrationRecommendation],
    components: dict[UUID, DigitalTwinComponent],
) -> list[PqcMigrationPackageChangeItem]:
    change_set: list[PqcMigrationPackageChangeItem] = []
    for recommendation in recommendations:
        if (
            not recommendation.supported_by_evidence
            or recommendation.component_id is None
            or recommendation.proposed_algorithm is None
            or recommendation.parameter_set is None
            or recommendation.proposed_algorithm != recommendation.parameter_set
        ):
            raise MigrationRecommendationUnavailableError
        algorithm = recommendation.proposed_algorithm
        allowed_roles = (
            {"key_establishment"}
            if algorithm.startswith("ML-KEM-")
            else {"digital_signature", "certificate_signature"}
            if algorithm.startswith("ML-DSA-")
            else set()
        )
        if (
            algorithm
            not in {
                "ML-KEM-512",
                "ML-KEM-768",
                "ML-KEM-1024",
                "ML-DSA-44",
                "ML-DSA-65",
                "ML-DSA-87",
            }
            or recommendation.original_role not in allowed_roles
        ):
            raise MigrationRecommendationUnavailableError
        component = components.get(recommendation.component_id)
        if component is None:
            raise MigrationRecommendationUnavailableError
        source_ref = recommendation.evidence.get("source_ref")
        if not isinstance(source_ref, str) or not source_ref:
            source_ref = component.source_ref
        change_set.append(
            PqcMigrationPackageChangeItem(
                recommendation_id=recommendation.id,
                component_id=component.id,
                component_name=component.name,
                source_ref=source_ref,
                original_algorithm=recommendation.original_algorithm,
                original_role=recommendation.original_role,
                target_algorithm=algorithm,
                parameter_set=recommendation.parameter_set,
                confidence=recommendation.confidence,
                evidence=recommendation.evidence,
                compatibility_considerations=(
                    recommendation.compatibility_considerations
                ),
            )
        )
    return change_set


class MigrationPackageNotReadyError(RuntimeError):
    pass


class MigrationRecommendationUnavailableError(RuntimeError):
    pass


class ConflictingMigrationRecommendationsError(RuntimeError):
    pass


class MigrationPackageTooLargeError(RuntimeError):
    pass
