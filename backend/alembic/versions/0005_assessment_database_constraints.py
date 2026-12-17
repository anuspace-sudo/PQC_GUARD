"""Enforce assessment evidence and hash constraints in the database.

Revision ID: 0005_assessment_db_constraints
Revises: 0004_assessment_integrity
"""

from collections.abc import Sequence
import json

import sqlalchemy as sa
from alembic import op

revision: str = "0005_assessment_db_constraints"
down_revision: str | None = "0004_assessment_integrity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DATABASE_EVIDENCE_MAX_BYTES = 65_536
MAX_EVIDENCE_DEPTH = 32


def _validate_json_value(value: object, depth: int = 0) -> None:
    if depth > MAX_EVIDENCE_DEPTH:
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
    if len(encoded) > 16_384:
        raise RuntimeError("Stored assessment evidence exceeds the size limit")
    return encoded


_EVIDENCE_VALIDATION_FUNCTIONS = (
    """
CREATE FUNCTION pqc_guard_compact_assessment_json(json_text text)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
DECLARE
    result text := '';
    current_character text;
    inside_string boolean := FALSE;
    escaped boolean := FALSE;
    character_index integer;
BEGIN
    FOR character_index IN 1..char_length(json_text) LOOP
        current_character := substr(json_text, character_index, 1);
        IF inside_string THEN
            result := result || current_character;
            IF escaped THEN
                escaped := FALSE;
            ELSIF current_character = E'\\\\' THEN
                escaped := TRUE;
            ELSIF current_character = '"' THEN
                inside_string := FALSE;
            END IF;
        ELSIF current_character = '"' THEN
            inside_string := TRUE;
            result := result || current_character;
        ELSIF current_character NOT IN (' ', E'\\t', E'\\n', E'\\r') THEN
            result := result || current_character;
        END IF;
    END LOOP;
    RETURN result;
END;
$$
""",

    f"""
CREATE FUNCTION pqc_guard_assessment_json_within_limits(
    payload json,
    current_depth integer
) RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
DECLARE
    child json;
BEGIN
    IF current_depth > {MAX_EVIDENCE_DEPTH} THEN
        RETURN FALSE;
    END IF;

    IF json_typeof(payload) = 'object' THEN
        FOR child IN
            SELECT item.value FROM json_each(payload) AS item(key, value)
        LOOP
            IF NOT pqc_guard_assessment_json_within_limits(
                child, current_depth + 1
            ) THEN
                RETURN FALSE;
            END IF;
        END LOOP;
    ELSIF json_typeof(payload) = 'array' THEN
        FOR child IN
            SELECT item.value FROM json_array_elements(payload) AS item(value)
        LOOP
            IF NOT pqc_guard_assessment_json_within_limits(
                child, current_depth + 1
            ) THEN
                RETURN FALSE;
            END IF;
        END LOOP;
    END IF;
    RETURN TRUE;
END;
$$
""",

    f"""
CREATE FUNCTION pqc_guard_assessment_evidence_is_valid(payload json)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
BEGIN
    IF json_typeof(payload) <> 'object' THEN
        RETURN FALSE;
    END IF;
    IF octet_length(payload::text) > {DATABASE_EVIDENCE_MAX_BYTES}
       OR octet_length(pqc_guard_compact_assessment_json(payload::text)) > 16384 THEN
        RETURN FALSE;
    END IF;
    RETURN pqc_guard_assessment_json_within_limits(payload, 0);
END;
$$
""",
)


def upgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        for statement in _EVIDENCE_VALIDATION_FUNCTIONS:
            op.execute(sa.text(statement))
        connection = op.get_bind()
        observations = sa.table(
            "assessment_observations",
            sa.column("id", sa.Uuid(as_uuid=True)),
            sa.column("evidence", sa.JSON()),
        )
        existing_rows = connection.execute(
            sa.select(observations.c.id, observations.c.evidence)
        ).mappings()
        for row in existing_rows:
            canonical_evidence = _canonical_evidence(row["evidence"]).decode("utf-8")
            connection.execute(
                sa.text(
                    "UPDATE assessment_observations "
                    "SET evidence = CAST(:evidence AS JSON) WHERE id = :id"
                ),
                {"evidence": canonical_evidence, "id": row["id"]},
            )
        op.create_check_constraint(
            "ck_assessment_runs_idempotency_hash_hex",
            "assessment_runs",
            "idempotency_key_hash IS NULL OR "
            "(length(idempotency_key_hash) = 64 AND "
            "idempotency_key_hash ~ '^[0-9a-f]{64}$')",
        )
        op.create_check_constraint(
            "ck_assessment_observations_evidence_sha256_hex",
            "assessment_observations",
            "length(evidence_sha256) = 64 AND "
            "evidence_sha256 ~ '^[0-9a-f]{64}$'",
        )
        op.create_check_constraint(
            "ck_assessment_observations_evidence_valid",
            "assessment_observations",
            "pqc_guard_assessment_evidence_is_valid(evidence)",
        )
    elif dialect == "sqlite":
        with op.batch_alter_table("assessment_runs") as batch_op:
            batch_op.create_check_constraint(
                "ck_assessment_runs_idempotency_hash_hex_sqlite",
                "idempotency_key_hash IS NULL OR "
                "(length(idempotency_key_hash) = 64 AND "
                "idempotency_key_hash NOT GLOB '*[^0-9a-f]*')",
            )
        with op.batch_alter_table("assessment_observations") as batch_op:
            batch_op.create_check_constraint(
                "ck_assessment_observations_evidence_sha256_hex_sqlite",
                "length(evidence_sha256) = 64 AND "
                "evidence_sha256 NOT GLOB '*[^0-9a-f]*'",
            )
            batch_op.create_check_constraint(
                "ck_assessment_observations_evidence_valid_sqlite",
                "json_type(evidence) = 'object' AND "
                f"length(CAST(evidence AS BLOB)) <= {DATABASE_EVIDENCE_MAX_BYTES} "
                "AND length(CAST(json(evidence) AS BLOB)) <= 16384",
            )
    else:
        raise RuntimeError(f"Unsupported migration dialect: {dialect}")


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        op.drop_constraint(
            "ck_assessment_observations_evidence_valid",
            "assessment_observations",
            type_="check",
        )
        op.drop_constraint(
            "ck_assessment_observations_evidence_sha256_hex",
            "assessment_observations",
            type_="check",
        )
        op.drop_constraint(
            "ck_assessment_runs_idempotency_hash_hex",
            "assessment_runs",
            type_="check",
        )
        op.execute(
            "DROP FUNCTION pqc_guard_assessment_evidence_is_valid(json)"
        )
        op.execute(
            "DROP FUNCTION pqc_guard_assessment_json_within_limits(json, integer)"
        )
        op.execute(
            "DROP FUNCTION pqc_guard_compact_assessment_json(text)"
        )
    elif dialect == "sqlite":
        with op.batch_alter_table("assessment_observations") as batch_op:
            batch_op.drop_constraint(
                "ck_assessment_observations_evidence_valid_sqlite",
                type_="check",
            )
            batch_op.drop_constraint(
                "ck_assessment_observations_evidence_sha256_hex_sqlite",
                type_="check",
            )
        with op.batch_alter_table("assessment_runs") as batch_op:
            batch_op.drop_constraint(
                "ck_assessment_runs_idempotency_hash_hex_sqlite",
                type_="check",
            )
    else:
        raise RuntimeError(f"Unsupported migration dialect: {dialect}")
