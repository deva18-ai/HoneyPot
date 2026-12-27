"""Add full name to user profiles.

Revision ID: 4bf08dbe3c1a
Revises: 921a83407831
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "4bf08dbe3c1a"
down_revision: str | Sequence[str] | None = "921a83407831"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if "users" in inspector.get_table_names() and "full_name" not in {
        column["name"] for column in inspector.get_columns("users")
    }:
        op.add_column(
            "users",
            sa.Column(
                "full_name", sa.String(length=200), nullable=False, server_default=""
            ),
        )


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if "users" in inspector.get_table_names() and "full_name" in {
        column["name"] for column in inspector.get_columns("users")
    }:
        op.drop_column("users", "full_name")
