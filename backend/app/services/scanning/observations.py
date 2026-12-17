import platform
import ssl
from datetime import datetime
from uuid import UUID

from app.models.assessment import AssessmentObservation
from app.services.scanning.tls import TLSProbeResult

SCANNER_NAME = "pqc-guard-tls-scanner"
SCANNER_VERSION = "2"


def build_tls_observations(
    assessment_id: UUID,
    hostname: str,
    probes: tuple[TLSProbeResult, ...],
) -> list[AssessmentObservation]:
    metadata = {
        "name": SCANNER_NAME,
        "version": SCANNER_VERSION,
        "python_version": platform.python_version(),
        "openssl_version": ssl.OPENSSL_VERSION,
        "protocols_probed": ["TLSv1.2", "TLSv1.3"],
        "cipher_enumeration_complete": False,
    }
    observations: list[AssessmentObservation] = []

    for probe in probes:
        common_evidence: dict[str, object] = {
            "source": "tls_socket_handshake",
            "scanner": metadata,
            "target_hostname": hostname,
            "peer_ip_address": probe.address,
            "tcp_port": 443,
            "attempted_tls_version": probe.attempted_tls_version,
            "probe_scope": "one_handshake_for_this_address_and_protocol",
        }
        handshake_evidence = {
            **common_evidence,
            "handshake_succeeded": probe.handshake_succeeded,
            "negotiated_tls_version": probe.negotiated_tls_version,
            "connection_time_ms": probe.connection_time_ms,
            "handshake_time_ms": probe.handshake_time_ms,
            "failure_code": probe.failure_code,
            "certificate_verified": probe.certificate_verified,
            "certificate_hostname_matches": (
                probe.certificate_hostname_matches
            ),
            "diagnostic_handshake_succeeded": (
                probe.diagnostic_handshake_succeeded
            ),
            "diagnostic_connection_time_ms": (
                probe.diagnostic_connection_time_ms
            ),
            "diagnostic_handshake_time_ms": (
                probe.diagnostic_handshake_time_ms
            ),
        }
        observations.append(
            _observation(
                assessment_id,
                "tls_handshake",
                probe.observed_at,
                handshake_evidence,
            )
        )

        if probe.cipher_suite is not None:
            observations.append(
                _observation(
                    assessment_id,
                    "tls_cipher_suite",
                    probe.observed_at,
                    {
                        **common_evidence,
                        "negotiated_tls_version": probe.negotiated_tls_version,
                        "cipher_suite": probe.cipher_suite,
                        "inventory_complete": False,
                        "inventory_scope": "one_negotiated_suite_from_one_handshake",
                    },
                )
            )

        if probe.certificate is not None:
            observations.append(
                _observation(
                    assessment_id,
                    "tls_certificate",
                    probe.observed_at,
                    {
                        **common_evidence,
                        "negotiated_tls_version": probe.negotiated_tls_version,
                        "certificate_verified": probe.certificate_verified,
                        "hostname_matches": probe.certificate_hostname_matches,
                        "certificate": probe.certificate,
                    },
                )
            )

        if probe.certificate_chain is not None:
            observations.append(
                _observation(
                    assessment_id,
                    "tls_certificate_chain",
                    probe.observed_at,
                    {
                        **common_evidence,
                        "negotiated_tls_version": probe.negotiated_tls_version,
                        "certificate_chain": probe.certificate_chain,
                    },
                )
            )

    return observations


def _observation(
    assessment_id: UUID,
    observation_type: str,
    observed_at: datetime,
    evidence: dict[str, object],
) -> AssessmentObservation:
    return AssessmentObservation(
        assessment_id=assessment_id,
        observation_type=observation_type,
        observed_at=observed_at,
        evidence=evidence,
    )
