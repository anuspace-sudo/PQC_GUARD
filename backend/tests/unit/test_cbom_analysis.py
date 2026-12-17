import hashlib
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.models.assessment import AssessmentObservation
from app.schemas.cbom import CBOMComponent
from app.services.cbom.generator import build_cbom
from app.services.vulnerability.conventional import (
    analyze_conventional_vulnerabilities,
)
from app.services.vulnerability.post_quantum import analyze_post_quantum_risks


def _observation(
    assessment_id,
    observation_type: str,
    evidence: dict[str, object],
    *,
    observed_at: datetime | None = None,
) -> AssessmentObservation:
    return AssessmentObservation(
        id=uuid4(),
        assessment_id=assessment_id,
        observation_type=observation_type,
        observed_at=observed_at or datetime.now(timezone.utc),
        evidence=evidence,
    )


def test_cbom_preserves_negotiated_cipher_facts_and_role_classifications() -> None:
    assessment_id = uuid4()
    observed_at = datetime.now(timezone.utc)
    cipher_observation = _observation(
        assessment_id,
        "tls_cipher_suite",
        {
            "source": "tls_socket_handshake",
            "negotiated_tls_version": "TLSv1.2",
            "cipher_suite": {
                "name": "ECDHE-RSA-AES128-GCM-SHA256",
                "secret_bits": 128,
            },
            "inventory_complete": False,
        },
        observed_at=observed_at,
    )
    certificate_observation = _observation(
        assessment_id,
        "tls_certificate",
        {
            "source": "tls_socket_handshake",
            "certificate_verified": True,
            "hostname_matches": True,
            "certificate": {
                "sha256_fingerprint": "ab" * 32,
                "public_key_algorithm": "RSA",
                "public_key_size_bits": 2048,
                "signature_algorithm_oid": "1.2.840.113549.1.1.11",
                "signature_hash_algorithm": "sha256",
                "key_usage": ["digital_signature", "key_encipherment"],
            },
        },
        observed_at=observed_at,
    )

    cbom = build_cbom(
        assessment_id, [cipher_observation, certificate_observation]
    )
    assert type(cbom).model_validate(cbom.model_dump(mode="json")) == cbom
    roles = {(component.algorithm, component.cryptographic_role) for component in cbom.components}
    risks = analyze_post_quantum_risks(cbom.components)

    assert cbom.inventory_complete is False
    assert ("ECDHE", "key_establishment") in roles
    assert ("RSA", "digital_signature") in roles
    assert ("RSA", "key_establishment") in roles
    assert ("AES", "symmetric_encryption") in roles
    assert ("SHA-256", "cryptographic_hash") in roles
    assert {risk.code for risk in risks} == {
        "PQC_ECDHE_KEY_ESTABLISHMENT",
        "PQC_RSA_KEY_ESTABLISHMENT",
        "PQC_RSA_SIGNATURE",
    }
    expected_observation_ids = {
        cipher_observation.id,
        certificate_observation.id,
    }
    assert all(component.evidence for component in cbom.components)
    assert all(
        evidence.observation_id in expected_observation_ids
        for component in cbom.components
        for evidence in component.evidence
    )


def test_tls13_cipher_does_not_infer_key_exchange_or_signature() -> None:
    assessment_id = uuid4()
    observation = _observation(
        assessment_id,
        "tls_cipher_suite",
        {
            "source": "tls_socket_handshake",
            "negotiated_tls_version": "TLSv1.3",
            "cipher_suite": {"name": "TLS_AES_256_GCM_SHA384"},
        },
    )

    cbom = build_cbom(assessment_id, [observation])
    roles = {component.cryptographic_role for component in cbom.components}

    assert roles == {"negotiated_cipher_suite", "symmetric_encryption", "cryptographic_hash"}
    assert analyze_post_quantum_risks(cbom.components) == []


def test_failed_handshake_does_not_infer_unsupported_tls_or_vulnerabilities() -> None:
    assessment_id = uuid4()
    observation = _observation(
        assessment_id,
        "tls_handshake",
        {
            "source": "tls_socket_handshake",
            "peer_ip_address": "8.8.8.8",
            "attempted_tls_version": "TLSv1.3",
            "handshake_succeeded": False,
            "failure_code": "connection_failed",
            "certificate_verified": None,
        },
    )

    cbom = build_cbom(assessment_id, [observation])
    assert cbom.tls_negotiations[0].handshake_succeeded is False
    assert cbom.tls_negotiations[0].negotiated_tls_version is None
    assert cbom.components == []
    assert analyze_conventional_vulnerabilities([observation]) == []


def test_unknown_key_usage_is_not_guessed_and_unverified_evidence_stays_marked() -> None:
    assessment_id = uuid4()
    observation = _observation(
        assessment_id,
        "tls_certificate",
        {
            "source": "tls_socket_handshake",
            "certificate_verified": False,
            "hostname_matches": False,
            "certificate": {
                "public_key_algorithm": "EC",
                "public_key_size_bits": 256,
                "signature_algorithm_oid": "1.2.840.10045.4.3.2",
                "key_usage": None,
            },
        },
    )

    cbom = build_cbom(assessment_id, [observation])
    public_key = next(
        component
        for component in cbom.components
        if component.cryptographic_role == "certificate_public_key"
    )
    risks = analyze_post_quantum_risks(cbom.components)

    assert public_key.algorithm == "EC"
    assert public_key.verification_status == "unverified"
    assert {risk.code for risk in risks} == {
        "PQC_EC_PUBLIC_KEY_ROLE_UNCONFIRMED",
        "PQC_ECDSA_SIGNATURE",
    }


def test_symmetric_and_hash_algorithms_are_not_marked_quantum_vulnerable() -> None:
    evidence_id = uuid4()
    from app.schemas.cbom import CBOMEvidenceReference

    component = CBOMComponent(
        bom_ref="aes",
        name="AES-256",
        algorithm="AES",
        algorithm_family="symmetric_encryption",
        cryptographic_role="symmetric_encryption",
        key_size_bits=256,
        confidence=0.99,
        verification_status="observed",
        evidence=[
            CBOMEvidenceReference(
                observation_id=evidence_id,
                observation_type="tls_cipher_suite",
                observed_at=datetime.now(timezone.utc),
                source="tls_socket_handshake",
                evidence_sha256="a" * 64,
                verification_status="observed",
            )
        ],
    )
    assert analyze_post_quantum_risks([component]) == []


def test_expired_certificate_and_weak_cipher_findings_are_evidence_backed() -> None:
    assessment_id = uuid4()
    observed_at = datetime.now(timezone.utc)
    expired_at = observed_at - timedelta(days=1)
    certificate = _observation(
        assessment_id,
        "tls_certificate",
        {
            "source": "tls_socket_handshake",
            "certificate_verified": False,
            "hostname_matches": True,
            "certificate": {
                "sha256_fingerprint": "cd" * 32,
                "not_valid_before": (observed_at - timedelta(days=30)).isoformat(),
                "not_valid_after": expired_at.isoformat(),
                "valid_at_observation": False,
                "signature_algorithm_oid": "1.2.840.113549.1.1.5",
                "signature_hash_algorithm": "sha1",
            },
        },
        observed_at=observed_at,
    )
    cipher = _observation(
        assessment_id,
        "tls_cipher_suite",
        {
            "source": "tls_socket_handshake",
            "negotiated_tls_version": "TLSv1.2",
            "cipher_suite": {"name": "AES256-SHA"},
        },
        observed_at=observed_at,
    )

    findings = analyze_conventional_vulnerabilities([certificate, cipher])

    assert {
        "TLS_CERTIFICATE_EXPIRED_cdcdcdcdcdcd",
        "TLS_CERTIFICATE_VERIFICATION_FAILED",
        "TLS_CERTIFICATE_WEAK_SIGNATURE_SHA1_cdcdcdcdcdcd",
        "TLS_WEAK_NEGOTIATED_CIPHER_"
        + hashlib.sha256(b"AES256-SHA").hexdigest()[:12],
    } == {finding.code for finding in findings}
    assert all(
        finding.observation_ids
        and finding.observation_ids <= {certificate.id, cipher.id}
        for finding in findings
    )


def test_not_yet_valid_certificate_is_distinct_from_expiration() -> None:
    assessment_id = uuid4()
    observed_at = datetime.now(timezone.utc)
    certificate = _observation(
        assessment_id,
        "tls_certificate",
        {
            "source": "tls_socket_handshake",
            "certificate": {
                "sha256_fingerprint": "12" * 32,
                "not_valid_before": (observed_at + timedelta(days=1)).isoformat(),
                "not_valid_after": (observed_at + timedelta(days=30)).isoformat(),
            },
        },
        observed_at=observed_at,
    )

    findings = analyze_conventional_vulnerabilities([certificate])

    assert [finding.code for finding in findings] == [
        "TLS_CERTIFICATE_NOT_YET_VALID_121212121212"
    ]
