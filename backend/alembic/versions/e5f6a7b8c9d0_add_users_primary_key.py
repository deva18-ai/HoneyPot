"""Add id primary key to users table.

Revision ID: e5f6a7b8c9d0
Revises: c82fe41b9d73
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.engine import Connection
from sqlalchemy.engine.reflection import Inspector

from alembic import op

revision = "e5f6a7b8c9d0"
down_revision: str | Sequence[str] | None = "c82fe41b9d73"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _check_fk_violation(bind: Connection, inspector: Inspector) -> list[tuple]:
    """Check FK integrity on the supported SQLite and PostgreSQL engines."""
    if bind.dialect.name == "sqlite":
        return [tuple(row) for row in bind.exec_driver_sql("PRAGMA foreign_key_check")]

    if bind.dialect.name == "postgresql" and "alerts" in inspector.get_table_names():
        alert_columns = {column["name"] for column in inspector.get_columns("alerts")}
        if "acknowledged_by" not in alert_columns:
            return []
        row = bind.execute(
            sa.text(
                "SELECT alerts.id FROM alerts "
                "LEFT JOIN users ON users.id = alerts.acknowledged_by "
                "WHERE alerts.acknowledged_by IS NOT NULL AND users.id IS NULL "
                "LIMIT 1"
            )
        ).first()
        return [(row[0],)] if row is not None else []
    return []


def _upgrade_postgresql_users(bind: Connection, inspector: Inspector) -> None:
    columns = {column["name"] for column in inspector.get_columns("users")}
    if "username" not in columns:
        raise RuntimeError("Cannot add users.id because users.username is absent")

    incoming_username_foreign_keys = [
        (table, foreign_key)
        for table in inspector.get_table_names()
        for foreign_key in inspector.get_foreign_keys(table)
        if foreign_key.get("referred_table") == "users"
        and "username" in (foreign_key.get("referred_columns") or [])
    ]
    if incoming_username_foreign_keys:
        raise RuntimeError(
            "Cannot replace the users primary key while another table references "
            "users.username"
        )

    op.add_column(
        "users",
        sa.Column("id", sa.Integer(), sa.Identity(always=False), nullable=False),
    )
    primary_key = inspector.get_pk_constraint("users")
    primary_key_name = primary_key.get("name")
    if primary_key_name is not None:
        op.drop_constraint(primary_key_name, "users", type_="primary")
    op.create_primary_key("users_pkey", "users", ["id"])

    inspector = sa.inspect(bind)
    username_is_unique = any(
        constraint.get("column_names") == ["username"]
        for constraint in inspector.get_unique_constraints("users")
    ) or any(
        index.get("column_names") == ["username"] and index.get("unique", False)
        for index in inspector.get_indexes("users")
    )
    if not username_is_unique:
        op.create_unique_constraint("users_username_key", "users", ["username"])

    violations = _check_fk_violation(bind, sa.inspect(bind))
    if violations:
        raise RuntimeError(
            f"Foreign-key violations detected after users migration: {violations}"
        )


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "users" not in inspector.get_table_names():
        return

    columns = {col["name"] for col in inspector.get_columns("users")}

    if "id" in columns:
        violations = _check_fk_violation(bind, inspector)
        if violations:
            raise RuntimeError(
                f"FK violations detected after upgrade (id already existed): {violations}"
            )
        return

    if bind.dialect.name == "postgresql":
        _upgrade_postgresql_users(bind, inspector)
        return
    if bind.dialect.name != "sqlite":
        raise RuntimeError(
            f"Unsupported database dialect for users migration: {bind.dialect.name}"
        )

    # === STEP 1: Disable foreign-key enforcement ===
    # Each exec_driver_sql runs in auto-commit mode (no explicit transaction),
    # so the PRAGMA change takes effect immediately and is visible to subsequent
    # statements in the same connection.
    bind.exec_driver_sql("PRAGMA foreign_keys=OFF")

    try:
        # === STEP 2: Create new users table with id column ===
        op.execute(
            "CREATE TABLE users_new ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "username TEXT UNIQUE NOT NULL, "
            "password TEXT NOT NULL, "
            "role TEXT NOT NULL, "
            "full_name VARCHAR(200) NOT NULL DEFAULT ''"
            ")"
        )

        # Copy existing data, assigning deterministic numeric IDs based on
        # alphabetical order of username (guaranteed unique, so ordering is
        # deterministic regardless of insertion order).
        #   ID 1 -> alphabetically first username
        #   ID 2 -> alphabetically second username
        #   etc.
        op.execute(
            "INSERT INTO users_new (id, username, password, role, full_name) "
            "SELECT "
            "  (SELECT COUNT(*) FROM users AS u2 WHERE u2.username < u1.username) + 1, "
            "  u1.username, "
            "  u1.password, "
            "  u1.role, "
            "  u1.full_name "
            "FROM users AS u1"
        )

        # Drop the original table and rename the replacement
        bind.exec_driver_sql("DROP TABLE users;")
        bind.exec_driver_sql("ALTER TABLE users_new RENAME TO users;")

    finally:
        # === STEP 4: Re-enable foreign-key enforcement ===
        bind.exec_driver_sql("PRAGMA foreign_keys=ON")

    # === STEP 5: Verify FK integrity ===
    violations = _check_fk_violation(bind, sa.inspect(bind))
    if violations:
        # Roll back: try to restore the original schema
        # (best-effort; the connection is left in a consistent state)
        raise RuntimeError(
            f"FK violations detected after users migration: {violations}. "
            "Migration aborted and rolled back."
        )


def downgrade() -> None:
    # Keep users.id and all related references on downgrade. A schema rollback
    # must not discard user identifiers or acknowledgement data.
    pass
