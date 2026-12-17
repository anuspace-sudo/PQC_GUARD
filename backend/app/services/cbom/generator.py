import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from app.models.assessment import AssessmentObservation
from app.schemas.cbom import (
    CBOMComponent,
    CBOMDocument,
    CBOMEvidenceReference,
    CBOMTLSNegotiation,
    VerificationStatus,
)
from app.services.cbom.classification import (
    ClassifiedAlgorithm,
    classify_certificate,
    classify_cipher_suite,
)


def build_cbom(
    assessment_id: UUID,
    observations: list[AssessmentObservation],
    *,
    generated_at: datetime | None = None,
) -> CBOMDocument:
    components_by_key: dict[str, dict[str, Any]] = {}
    negotiations: list[CBOMTLSNegotiation] = []

    for observation in observations:
        evidence = _object(observation.evidence)
        reference = evidence_reference_for_observation(observation)
        if observation.observation_type == "tls_handshake":
            negotiations.append(
                CBOMTLSNegotiation(
                    observation_id=observation.id,
                    address=_string(evidence.get("peer_ip_address")),
                    attempted_tls_version=_string(
                        evidence.get("attempted_tls_version")
                    ),
                    handshake_succeeded=_boolean(
                        evidence.get("handshake_succeeded")
                    ),
                    negotiated_tls_version=_string(
                        evidence.get("negotiated_tls_version")
                    ),
                    failure_code=_string(evidence.get("failure_code")),
                    observed_at=observation.observed_at,
                    evidence_sha256=observation.evidence_sha256,
                )
            )
        elif observation.observation_type == "tls_cipher_suite":
            cipher = _object(evidence.get("cipher_suite"))
            cipher_name = _string(cipher.get("name"))
            if cipher_name is None:
                continue
            tls_version = _string(evidence.get("negotiated_tls_version"))
            suite_component = ClassifiedAlgorithm(
                name=cipher_name,
                algorithm=None,
                algorithm_family="unknown",
                cryptographic_role="negotiated_cipher_suite",
                confidence=1.0,
                cipher_suite=cipher_name,
            )
            _add_component(
                components_by_key,
                suite_component,
                reference,
                tls_version,
            )
            for component in classify_cipher_suite(cipher_name, tls_version):
                _add_component(
                    components_by_key,
                    component,
                    reference,
                    tls_version,
                )
        elif observation.observation_type == "tls_certificate":
            certificate = _object(evidence.get("certificate"))
            for component in classify_certificate(certificate):
                _add_component(
                    components_by_key,
                    component,
                    reference,
                    _string(evidence.get("negotiated_tls_version")),
                    verification_status=_verification_status(
                        evidence.get("certificate_verified"),
                        evidence.get("hostname_matches"),
                    ),
                )
        elif observation.observation_type == "tls_certificate_chain":
            chain = _object(evidence.get("certificate_chain"))
            certificates = chain.get("certificates")
            if isinstance(certificates, list):
                for certificate_value in certificates:
                    certificate = _object(certificate_value)
                    for component in classify_certificate(certificate):
                        _add_component(
                            components_by_key,
                            component,
                            reference,
                            _string(evidence.get("negotiated_tls_version")),
                        )

    components = [
        CBOMComponent(
            bom_ref=entry["bom_ref"],
            name=entry["name"],
            algorithm=entry["algorithm"],
            algorithm_family=entry["algorithm_family"],
            cryptographic_role=entry["cryptographic_role"],
            public_key_algorithm=entry["public_key_algorithm"],
            key_size_bits=entry["key_size_bits"],
            signature_algorithm=entry["signature_algorithm"],
            tls_version=entry["tls_version"],
            cipher_suite=entry["cipher_suite"],
            certificate_details=entry["certificate_details"],
            confidence=entry["confidence"],
            verification_status=entry["verification_status"],
            evidence=list(entry["evidence"].values()),
        )
        for entry in components_by_key.values()
    ]
    return CBOMDocument(
        schema_version=1,
        assessment_id=assessment_id,
        generated_at=generated_at or datetime.now(timezone.utc),
        tls_negotiations=negotiations,
        components=components,
    )


def _add_component(
    components_by_key: dict[str, dict[str, Any]],
    component: ClassifiedAlgorithm,
    reference: CBOMEvidenceReference,
    tls_version: str | None,
    *,
    verification_status: VerificationStatus | None = None,
) -> None:
    certificate_details = component.certificate_details
    identity = {
        "name": component.name,
        "algorithm": component.algorithm,
        "family": component.algorithm_family,
        "role": component.cryptographic_role,
        "public_key_algorithm": component.public_key_algorithm,
        "key_size_bits": component.key_size_bits,
        "signature_algorithm": component.signature_algorithm,
        "tls_version": tls_version,
        "cipher_suite": component.cipher_suite,
        "certificate_fingerprint": (
            certificate_details.get("sha256_fingerprint")
            if isinstance(certificate_details, dict)
            else None
        ),
    }
    key = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    entry = components_by_key.get(key)
    if entry is None:
        reference_status = verification_status or reference.verification_status
        components_by_key[key] = {
            "bom_ref": "pg-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:24],
            "name": component.name,
            "algorithm": component.algorithm,
            "algorithm_family": component.algorithm_family,
            "cryptographic_role": component.cryptographic_role,
            "public_key_algorithm": component.public_key_algorithm,
            "key_size_bits": component.key_size_bits,
            "signature_algorithm": component.signature_algorithm,
            "tls_version": tls_version,
            "cipher_suite": component.cipher_suite,
            "certificate_details": certificate_details,
            "confidence": component.confidence,
            "verification_status": reference_status,
            "evidence": {},
        }
        entry = components_by_key[key]
    elif isinstance(certificate_details, dict):
        current_details = entry["certificate_details"]
        if not isinstance(current_details, dict) or len(certificate_details) > len(
            current_details
        ):
            entry["certificate_details"] = certificate_details
    reference_key = str(reference.observation_id)
    entry["evidence"][reference_key] = reference
    if verification_status is not None:
        priority: dict[VerificationStatus, int] = {
            "observed": 0,
            "unknown": 1,
            "verified": 2,
            "unverified": 3,
        }
        current_status = entry["verification_status"]
        if priority[verification_status] > priority[current_status]:
            entry["verification_status"] = verification_status


def evidence_reference_for_observation(
    observation: AssessmentObservation,
) -> CBOMEvidenceReference:
    evidence = _object(observation.evidence)
    certificate_verified = evidence.get("certificate_verified")
    hostname_matches = evidence.get(
        "hostname_matches", evidence.get("certificate_hostname_matches")
    )
    if certificate_verified is False or hostname_matches is False:
        verification_status = "unverified"
    elif certificate_verified is True and hostname_matches is True:
        verification_status = "verified"
    elif observation.observation_type.startswith("tls_certificate"):
        verification_status = "unknown"
    else:
        verification_status = "observed"
    return CBOMEvidenceReference(
        observation_id=observation.id,
        observation_type=observation.observation_type,
        observed_at=observation.observed_at,
        source=_string(evidence.get("source")),
        evidence_sha256=observation.evidence_sha256,
        verification_status=verification_status,
    )


def _verification_status(
    certificate_verified: object, hostname_matches: object
) -> str:
    if certificate_verified is False or hostname_matches is False:
        return "unverified"
    if certificate_verified is True and hostname_matches is True:
        return "verified"
    return "unknown"


def _object(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _string(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _boolean(value: object) -> bool | None:
    return value if isinstance(value, bool) else None
