import hashlib
import json
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.models.assessment import (
    MAX_ASSESSMENT_EVIDENCE_BYTES,
    AssessmentObservation,
)
from app.schemas.assessment import AssessmentCreateRequest


def test_assessment_request_requires_tls_scope_and_explicit_authorization() -> None:
    request = AssessmentCreateRequest(
        website_id=uuid4(),
        scope="tls",
        authorization_confirmed=True,
    )

    assert request.scope == "tls"
    assert request.authorization_confirmed is True


@pytest.mark.parametrize(
    "payload",
    [
        {
            "website_id": str(uuid4()),
            "scope": "source_code",
            "authorization_confirmed": True,
        },
        {
            "website_id": str(uuid4()),
            "scope": "tls",
            "authorization_confirmed": False,
        },
        {
            "website_id": str(uuid4()),
            "scope": "tls",
            "authorization_confirmed": True,
            "url": "http://127.0.0.1",
        },
        {
            "website_id": str(uuid4()),
            "scope": "tls",
            "authorization_confirmed": True,
            "target_ip": "127.0.0.1",
        },
    ],
)
def test_assessment_request_rejects_unsupported_scope_or_target_overrides(
    payload: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        AssessmentCreateRequest.model_validate(payload)


def test_assessment_evidence_is_bounded_and_gets_a_canonical_digest() -> None:
    evidence = {"z": 2, "a": {"fingerprint": "abc"}}
    observation = AssessmentObservation(
        assessment_id=uuid4(),
        observation_type="tls_certificate",
        observed_at=datetime.now(timezone.utc),
        evidence=evidence,
    )
    canonical = json.dumps(
        evidence,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

    assert len(canonical) <= MAX_ASSESSMENT_EVIDENCE_BYTES
    assert observation.evidence_sha256 == hashlib.sha256(canonical).hexdigest()


@pytest.mark.parametrize(
    "evidence",
    [
        [],
        {"invalid": object()},
        {"invalid": float("nan")},
        {1: "non-string object key"},
        {"payload": "x" * MAX_ASSESSMENT_EVIDENCE_BYTES},
    ],
)
def test_assessment_evidence_rejects_invalid_or_oversized_values(
    evidence: object,
) -> None:
    observation = AssessmentObservation(
        assessment_id=uuid4(),
        observation_type="tls_certificate",
        observed_at=datetime.now(timezone.utc),
        evidence={},
    )
    with pytest.raises(ValueError):
        setattr(
            observation,
            "evidence",
            evidence,
        )
