"""Enforce assessment finding uniqueness and nonblank descriptions.

Revision ID: 0007_finding_integrity
Revises: 0006_finding_descriptions
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_finding_integrity"
down_revision: str | None = "0006_finding_descriptions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _blank_description_predicate(dialect: str) -> str:
    if dialect == "postgresql":
        return "description IS NULL OR description !~ '[^[:space:]]'"
    if dialect == "sqlite":
        whitespace = " ' ' || char(9) || char(10) || char(11) || char(12) || char(13)"
        return (
            "description IS NULL OR length(trim(description,"
            f"{whitespace})) = 0"
        )
    raise RuntimeError(f"Unsupported migration dialect: {dialect}")


def upgrade() -> None:
    connection = op.get_bind()
    dialect = connection.dialect.name
    blank_predicate = _blank_description_predicate(dialect)
    findings = sa.table(
        "assessment_findings",
        sa.column("id", sa.Uuid(as_uuid=True)),
        sa.column("assessment_id", sa.Uuid(as_uuid=True)),
        sa.column("code", sa.String(length=64)),
        sa.column("title", sa.String(length=200)),
        sa.column("description", sa.String(length=2000)),
    )

    unrepairable = connection.execute(
        sa.select(findings.c.id).where(
            sa.text(blank_predicate.replace("description", "title"))
        ).limit(1)
    ).first()
    if unrepairable is not None:
        raise RuntimeError(
            "Cannot migrate assessment findings with blank descriptions "
            "and blank titles"
        )

    connection.execute(
        findings.update()
        .where(sa.text(blank_predicate))
        .values(description=findings.c.title)
    )

    duplicate = connection.execute(
        sa.select(findings.c.assessment_id, findings.c.code)
        .group_by(findings.c.assessment_id, findings.c.code)
        .having(sa.func.count() > 1)
        .limit(1)
    ).first()
    if duplicate is not None:
        raise RuntimeError(
            "Cannot add assessment finding uniqueness while duplicate "
            "(assessment_id, code) rows exist"
        )

    if dialect == "postgresql":
        op.create_unique_constraint(
            "uq_assessment_findings_assessment_code",
            "assessment_findings",
            ["assessment_id", "code"],
        )
        op.create_check_constraint(
            "ck_assessment_findings_description_nonblank",
            "assessment_findings",
            "description ~ '[^[:space:]]'",
        )
    elif dialect == "sqlite":
        with op.batch_alter_table("assessment_findings") as batch_op:
            batch_op.create_unique_constraint(
                "uq_assessment_findings_assessment_code",
                ["assessment_id", "code"],
            )
            batch_op.create_check_constraint(
                "ck_assessment_findings_description_nonblank_sqlite",
                "length(trim(description, ' ' || char(9) || char(10) || "
                "char(11) || char(12) || char(13))) > 0",
            )
    else:
        raise RuntimeError(f"Unsupported migration dialect: {dialect}")


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        op.drop_constraint(
            "ck_assessment_findings_description_nonblank",
            "assessment_findings",
            type_="check",
        )
        op.drop_constraint(
            "uq_assessment_findings_assessment_code",
            "assessment_findings",
            type_="unique",
        )
    elif dialect == "sqlite":
        with op.batch_alter_table("assessment_findings") as batch_op:
            batch_op.drop_constraint(
                "ck_assessment_findings_description_nonblank_sqlite",
                type_="check",
            )
            batch_op.drop_constraint(
                "uq_assessment_findings_assessment_code",
                type_="unique",
            )
    else:
        raise RuntimeError(f"Unsupported migration dialect: {dialect}")
