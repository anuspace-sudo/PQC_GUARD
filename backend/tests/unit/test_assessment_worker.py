import pytest
from pydantic import ValidationError

from app.workers.assessment_worker import retry_delay_seconds
from app.workers.config import AssessmentWorkerSettings


def test_retry_delay_grows_exponentially_with_bounded_jitter() -> None:
    assert retry_delay_seconds(
        1, 10, 30, jitter_value=0
    ) == 10
    assert retry_delay_seconds(
        2, 10, 30, jitter_value=1
    ) == 25
    assert retry_delay_seconds(
        8, 10, 30, jitter_value=1
    ) == 30


@pytest.mark.parametrize(
    ("attempt_count", "base_seconds", "max_seconds", "jitter_value"),
    (
        (0, 1, 10, 0),
        (1, 0, 10, 0),
        (1, 10, 5, 0),
        (1, 1, 10, 1.1),
    ),
)
def test_retry_delay_rejects_invalid_parameters(
    attempt_count: int,
    base_seconds: float,
    max_seconds: float,
    jitter_value: float,
) -> None:
    with pytest.raises(ValueError):
        retry_delay_seconds(
            attempt_count,
            base_seconds,
            max_seconds,
            jitter_value=jitter_value,
        )


def test_worker_settings_reject_heartbeat_not_shorter_than_lease() -> None:
    with pytest.raises(ValidationError):
        AssessmentWorkerSettings(
            postgres_password="test-only",
            lease_duration_seconds=20,
            heartbeat_interval_seconds=20,
        )
