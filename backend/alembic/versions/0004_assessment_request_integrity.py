"""Add assessment request idempotency and evidence digests.

Revision ID: 0004_assessment_integrity
Revises: 0003_cryptographic_assessments
"""

import hashlib
import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_assessment_integrity"
down_revision: str | None = "0003_cryptographic_assessments"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MAX_ASSESSMENT_EVIDENCE_BYTES = 16_384
MAX_ASSESSMENT_EVIDENCE_DEPTH = 32
IDEMPOTENCY_ARCHIVE_TABLE = "assessment_idempotency_archive"


def _validate_json_value(value: object, depth: int = 0) -> None:
    if depth > MAX_ASSESSMENT_EVIDENCE_DEPTH:
        raise RuntimeError("Stored assessment evidence is nested too deeply")
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise RuntimeError("Stored assessment evidence has non-string keys")
        for nested_value in value.values():
            _validate_json_value(nested_value, depth + 1)
    elif isinstance(value, list):
        for nested_value in value:
            _validate_json_value(nested_value, depth + 1)
    elif value is None or isinstance(value, (str, bool, int, float)):
        return
    else:
        raise RuntimeError("Stored assessment evidence is not valid JSON")


def _canonical_evidence(value: object) -> bytes:
    if not isinstance(value, dict):
        raise RuntimeError("Stored assessment evidence is not a JSON object")
    _validate_json_value(value)
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise RuntimeError("Stored assessment evidence is not valid JSON") from exc
    if len(encoded) > MAX_ASSESSMENT_EVIDENCE_BYTES:
        raise RuntimeError("Stored assessment evidence exceeds the size limit")
    return encoded


def _restore_idempotency_archive(connection: sa.Connection) -> None:
    if not sa.inspect(connection).has_table(IDEMPOTENCY_ARCHIVE_TABLE):
        return

    archive = sa.table(
        IDEMPOTENCY_ARCHIVE_TABLE,
        sa.column("assessment_id", sa.Uuid(as_uuid=True)),
        sa.column("requested_by_user_id", sa.Uuid(as_uuid=True)),
        sa.column("idempotency_key_hash", sa.String(length=64)),
    )
    assessment_runs = sa.table(
        "assessment_runs",
        sa.column("id", sa.Uuid(as_uuid=True)),
        sa.column("requested_by_user_id", sa.Uuid(as_uuid=True)),
        sa.column("idempotency_key_hash", sa.String(length=64)),
    )
    archived_rows = connection.execute(sa.select(archive)).mappings()
    for row in archived_rows:
        requester_id = connection.scalar(
            sa.select(assessment_runs.c.requested_by_user_id).where(
                assessment_runs.c.id == row["assessment_id"]
            )
        )
        if requester_id is None:
            continue
        if requester_id != row["requested_by_user_id"]:
            raise RuntimeError(
                "Archived assessment idempotency requester does not match"
            )
        connection.execute(
            assessment_runs.update()
            .where(assessment_runs.c.id == row["assessment_id"])
            .values(idempotency_key_hash=row["idempotency_key_hash"])
        )
    op.drop_table(IDEMPOTENCY_ARCHIVE_TABLE)


def upgrade() -> None:
    op.add_column(
        "assessment_runs",
        sa.Column("idempotency_key_hash", sa.String(length=64), nullable=True),
    )
    op.create_index(
        "uq_assessment_runs_requester_idempotency",
        "assessment_runs",
        ["requested_by_user_id", "idempotency_key_hash"],
        unique=True,
    )
    _restore_idempotency_archive(op.get_bind())

    observations = sa.table(
        "assessment_observations",
        sa.column("id", sa.Uuid(as_uuid=True)),
        sa.column("evidence", sa.JSON()),
        sa.column("evidence_sha256", sa.String(length=64)),
    )
    connection = op.get_bind()
    rows = connection.execute(
        sa.select(observations.c.id, observations.c.evidence)
    ).mappings()
    for row in rows:
        digest = hashlib.sha256(_canonical_evidence(row["evidence"])).hexdigest()
        connection.execute(
            observations.update()
            .where(observations.c.id == row["id"])
            .values(evidence_sha256=digest)
        )

    with op.batch_alter_table("assessment_observations") as batch_op:
        batch_op.alter_column(
            "evidence_sha256",
            existing_type=sa.String(length=64),
            nullable=False,
        )


def downgrade() -> None:
    connection = op.get_bind()
    if sa.inspect(connection).has_table(IDEMPOTENCY_ARCHIVE_TABLE):
        raise RuntimeError("Assessment idempotency archive already exists")
    op.create_table(
        IDEMPOTENCY_ARCHIVE_TABLE,
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("requested_by_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("idempotency_key_hash", sa.String(length=64), nullable=False),
        sa.UniqueConstraint(
            "requested_by_user_id",
            "idempotency_key_hash",
            name="uq_assessment_idempotency_archive_requester_hash",
        ),
    )
    assessment_runs = sa.table(
        "assessment_runs",
        sa.column("id", sa.Uuid(as_uuid=True)),
        sa.column("requested_by_user_id", sa.Uuid(as_uuid=True)),
        sa.column("idempotency_key_hash", sa.String(length=64)),
    )
    archive = sa.table(
        IDEMPOTENCY_ARCHIVE_TABLE,
        sa.column("assessment_id", sa.Uuid(as_uuid=True)),
        sa.column("requested_by_user_id", sa.Uuid(as_uuid=True)),
        sa.column("idempotency_key_hash", sa.String(length=64)),
    )
    connection.execute(
        archive.insert().from_select(
            [
                "assessment_id",
                "requested_by_user_id",
                "idempotency_key_hash",
            ],
            sa.select(
                assessment_runs.c.id,
                assessment_runs.c.requested_by_user_id,
                assessment_runs.c.idempotency_key_hash,
            ).where(assessment_runs.c.idempotency_key_hash.is_not(None)),
        )
    )
    with op.batch_alter_table("assessment_observations") as batch_op:
        batch_op.alter_column(
            "evidence_sha256",
            existing_type=sa.String(length=64),
            nullable=True,
        )
    op.drop_index(
        "uq_assessment_runs_requester_idempotency",
        table_name="assessment_runs",
    )
    with op.batch_alter_table("assessment_runs") as batch_op:
        batch_op.drop_column("idempotency_key_hash")
