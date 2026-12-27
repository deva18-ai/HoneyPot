"""Add the MITRE references column when missing.

Revision ID: a7d4c91e6b20
Revises: c03f58a07a1e
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "a7d4c91e6b20"
down_revision: str | Sequence[str] | None = "c03f58a07a1e"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "mitre_techniques" not in inspector.get_table_names():
        return

    columns = {column["name"] for column in inspector.get_columns("mitre_techniques")}
    if "references" not in columns:
        op.add_column(
            "mitre_techniques",
            sa.Column("references", sa.Text(), nullable=True),
        )


def downgrade() -> None:
    # Keep the column and any references written after upgrade. Restore a
    # pre-upgrade database backup if a full schema rollback is required.
    pass
