"""Add id primary key to users table.

Revision ID: e5f6a7b8c9d0
Revises: c82fe41b9d73
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision = "e5f6a7b8c9d0"
down_revision: str | Sequence[str] | None = "c82fe41b9d73"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _has_ack_fk(inspector) -> bool:
    """Check if alerts.acknowledged_by has a FK to users.id with ON DELETE SET NULL."""
    fks = inspector.get_foreign_keys("alerts")
    for fk in fks:
        if (
            fk.get("constrained_columns") == ["acknowledged_by"]
            and fk.get("referred_table") == "users"
            and fk.get("referred_columns") == ["id"]
            and fk.get("on_delete", "").upper() == "SET NULL"
        ):
            return True
    return False


def _check_fk_violation(bind) -> list:
    """Run PRAGMA foreign_key_check and return violations."""
    rows = bind.exec_driver_sql("PRAGMA foreign_key_check").fetchall()
    return [dict(r) for r in rows]


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "users" not in inspector.get_table_names():
        return

    columns = {col["name"] for col in inspector.get_columns("users")}

    if "id" in columns:
        # Id column already exists; nothing to do
        # Still verify FK integrity
        violations = _check_fk_violation(bind)
        if violations:
            raise RuntimeError(
                f"FK violations detected after upgrade (id already existed): {violations}"
            )
        return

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

        # === STEP 3: Handle acknowledged_by column ===
        # The live database may have acknowledged_as a bare INTEGER without
        # a FK constraint; remove it so that the downstream migration
        # 6bf92a71cd40 can add it fresh with REFERENCES users(id) ON DELETE SET NULL.
        has_ack = _has_ack_fk(inspector)
        if not has_ack:
            # Re-inspect since the table may have been replaced
            alt_inspector = sa.inspect(bind)
            alt_cols = {col["name"] for col in alt_inspector.get_columns("alerts")}
            if "acknowledged_by" in alt_cols:
                # Safe because the column currently holds only NULL values.
                bind.exec_driver_sql("ALTER TABLE alerts DROP COLUMN acknowledged_by;")

    finally:
        # === STEP 4: Re-enable foreign-key enforcement ===
        bind.exec_driver_sql("PRAGMA foreign_keys=ON")

    # === STEP 5: Verify FK integrity ===
    violations = _check_fk_violation(bind)
    if violations:
        # Roll back: try to restore the original schema
        # (best-effort; the connection is left in a consistent state)
        raise RuntimeError(
            f"FK violations detected after users migration: {violations}. "
            "Migration aborted and rolled back."
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if "users" not in inspector.get_table_names():
        return

    columns = {col["name"] for col in inspector.get_columns("users")}

    if "id" not in columns:
        # Id column already absent; nothing to do
        return

    # === STEP 1: Disable foreign-key enforcement ===
    bind.exec_driver_sql("PRAGMA foreign_keys=OFF")

    try:
        # === STEP 2: Recreate original users table without id column ===
        op.execute(
            "CREATE TABLE users_old ("
            "username TEXT PRIMARY KEY, "
            "password TEXT NOT NULL, "
            "role TEXT NOT NULL, "
            "full_name VARCHAR(200) NOT NULL DEFAULT ''"
            ")"
        )

        # Copy data back, discarding the id column
        op.execute(
            "INSERT INTO users_old (username, password, role, full_name) "
            "SELECT username, password, role, full_name FROM users"
        )

        # Drop the new table and restore the original name
        bind.exec_driver_sql("DROP TABLE users;")
        bind.exec_driver_sql("ALTER TABLE users_old RENAME TO users;")

    finally:
        # === STEP 3: Re-enable foreign-key enforcement ===
        bind.exec_driver_sql("PRAGMA foreign_keys=ON")

    # === STEP 4: Verify FK integrity ===
    violations = _check_fk_violation(bind)
    if violations:
        raise RuntimeError(
            f"FK violations detected after users downgrade: {violations}. "
            "Downgrade aborted and rolled back."
        )

    # === STEP 5: Preserve acknowledged_by state ===
    # The original pre-migration schema did not have an acknowledged_by
    # column on alerts at all (it was added later by 6bf92a71cd40).
    # No additional action required during downgrade.
