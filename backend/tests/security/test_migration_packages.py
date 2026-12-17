from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.schemas.digital_twin import PqcMigrationPackageCreateRequest


def test_migration_package_requires_explicit_owner_approval() -> None:
    with pytest.raises(ValidationError):
        PqcMigrationPackageCreateRequest.model_validate(
            {
                "owner_approval_confirmed": False,
                "recommendation_ids": [str(uuid4())],
            }
        )


@pytest.mark.parametrize(
    "payload",
    [
        {"owner_approval_confirmed": True, "recommendation_ids": []},
        {
            "owner_approval_confirmed": True,
            "recommendation_ids": [str(uuid4()), str(uuid4())],
            "deployment_target": "production",
        },
    ],
)
def test_migration_package_rejects_empty_or_extra_request_fields(
    payload: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        PqcMigrationPackageCreateRequest.model_validate(payload)


def test_migration_package_rejects_duplicate_recommendations() -> None:
    recommendation_id = str(uuid4())
    with pytest.raises(ValidationError):
        PqcMigrationPackageCreateRequest.model_validate(
            {
                "owner_approval_confirmed": True,
                "recommendation_ids": [recommendation_id, recommendation_id],
            }
        )


def test_migration_package_limits_selected_recommendations() -> None:
    with pytest.raises(ValidationError):
        PqcMigrationPackageCreateRequest.model_validate(
            {
                "owner_approval_confirmed": True,
                "recommendation_ids": [str(uuid4()) for _ in range(65)],
            }
        )
