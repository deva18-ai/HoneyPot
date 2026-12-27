"""Add the event classification field when missing.

Revision ID: c03f58a07a1e
Revises: 4bf08dbe3c1a
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c03f58a07a1e"
down_revision: str | Sequence[str] | None = "4bf08dbe3c1a"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())
    if "events" not in tables:
        return

    columns = {column["name"] for column in inspector.get_columns("events")}
    if "classification" not in columns:
        op.add_column(
            "events", sa.Column("classification", sa.String(length=200), nullable=True)
        )

    inspector = sa.inspect(bind)
    indexes = {index["name"] for index in inspector.get_indexes("events")}
    if "ix_events_classification_time" not in indexes and {
        "classification",
        "timestamp",
    }.issubset({column["name"] for column in inspector.get_columns("events")}):
        op.create_index(
            "ix_events_classification_time",
            "events",
            ["classification", "timestamp"],
            unique=False,
        )


def downgrade() -> None:
    # Keep the column and its data on downgrade. A schema rollback is not a
    # safe substitute for restoring a pre-upgrade backup.
    pass
