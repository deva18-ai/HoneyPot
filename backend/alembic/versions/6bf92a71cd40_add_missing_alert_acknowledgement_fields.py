"""Add missing alert acknowledgement fields when absent.

Revision ID: 6bf92a71cd40
Revises: c82fe41b9d73
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "6bf92a71cd40"
down_revision: str | Sequence[str] | None = "e5f6a7b8c9d0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "alerts" not in inspector.get_table_names():
        return

    columns = {column["name"] for column in inspector.get_columns("alerts")}
    if "acknowledged" not in columns:
        op.add_column(
            "alerts",
            sa.Column(
                "acknowledged",
                sa.Boolean(),
                nullable=True,
                server_default=sa.false(),
            ),
        )
    if "acknowledged_at" not in columns:
        op.add_column(
            "alerts",
            sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        )
    if "acknowledged_by" not in columns:
        # SQLite can add a REFERENCES clause when it is part of the column
        # definition, but Alembic's separate constraint operation is unsupported.
        op.execute(
            "ALTER TABLE alerts ADD COLUMN acknowledged_by INTEGER "
            "REFERENCES users(id) ON DELETE SET NULL"
        )

    inspector = sa.inspect(bind)
    columns = {column["name"] for column in inspector.get_columns("alerts")}
    indexes = {index["name"] for index in inspector.get_indexes("alerts")}
    required_columns = {"acknowledged", "created_at"}
    if "ix_alerts_ack_time" not in indexes and required_columns.issubset(columns):
        op.create_index(
            "ix_alerts_ack_time",
            "alerts",
            ["acknowledged", "created_at"],
            unique=False,
        )


def downgrade() -> None:
    # Keep acknowledgement values and schema on downgrade. Restore a backup if
    # a full schema rollback is required.
    pass
