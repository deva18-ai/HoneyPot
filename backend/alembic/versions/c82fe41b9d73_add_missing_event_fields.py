"""Add missing event enrichment fields when absent.

Revision ID: c82fe41b9d73
Revises: a7d4c91e6b20
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c82fe41b9d73"
down_revision: str | Sequence[str] | None = "a7d4c91e6b20"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "events" not in inspector.get_table_names():
        return

    columns = {column["name"] for column in inspector.get_columns("events")}
    missing_columns = (
        ("mitre_techniques", sa.Text()),
        ("confidence", sa.String(length=20)),
        ("enriched_data", sa.Text()),
    )
    for column_name, column_type in missing_columns:
        if column_name not in columns:
            op.add_column("events", sa.Column(column_name, column_type, nullable=True))


def downgrade() -> None:
    # Preserve values written after this migration. Restore a backup if a full
    # schema rollback is required.
    pass
