"""Repair alert acknowledgement constraints and index.

Revision ID: d174c6a8f923
Revises: 6bf92a71cd40
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "d174c6a8f923"
down_revision: str | Sequence[str] | None = "6bf92a71cd40"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _has_acknowledged_by_foreign_key(foreign_keys: list[dict]) -> bool:
    return any(
        foreign_key.get("constrained_columns") == ["acknowledged_by"]
        and foreign_key.get("referred_table") == "users"
        and foreign_key.get("referred_columns") == ["id"]
        and foreign_key.get("on_delete", "").upper() == "SET NULL"
        for foreign_key in foreign_keys
    )


def _sqlite_foreign_keys(bind, inspector) -> list[dict]:
    reflected = inspector.get_foreign_keys("alerts")
    rows = bind.exec_driver_sql("PRAGMA foreign_key_list(alerts)").all()
    grouped: dict[int, list] = {}
    for row in rows:
        grouped.setdefault(row[0], []).append(row)

    result = []
    for group in grouped.values():
        group.sort(key=lambda row: row[1])
        constrained_columns = [row[3] for row in group]
        referred_columns = [row[4] for row in group]
        referred_table = group[0][2]
        reflected_match = next(
            (
                foreign_key
                for foreign_key in reflected
                if foreign_key.get("constrained_columns") == constrained_columns
                and foreign_key.get("referred_table") == referred_table
                and foreign_key.get("referred_columns") == referred_columns
            ),
            {},
        )
        result.append(
            {
                "name": reflected_match.get("name")
                or f"fk_alerts_{constrained_columns[0]}_{referred_table}",
                "constrained_columns": constrained_columns,
                "referred_table": referred_table,
                "referred_columns": referred_columns,
                "on_update": group[0][5],
                "on_delete": group[0][6],
            }
        )
    return result


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "sqlite":
        raise RuntimeError("This acknowledgement repair is SQLite-specific")

    # SQLite's legacy driver may leave DDL outside a transaction. Start one
    # explicitly before inspection or batch table recreation so the table copy,
    # replacement, index repair, and Alembic version update can roll back as a
    # unit. Foreign-key enforcement remains enabled when the connection enables it.
    raw_connection = bind.connection.driver_connection
    if not getattr(raw_connection, "in_transaction", False):
        bind.exec_driver_sql("BEGIN IMMEDIATE")

    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())
    if "alerts" not in tables:
        return

    columns = {column["name"] for column in inspector.get_columns("alerts")}
    foreign_keys = _sqlite_foreign_keys(bind, inspector)
    ack_foreign_keys = [
        foreign_key
        for foreign_key in foreign_keys
        if "acknowledged_by" in foreign_key["constrained_columns"]
    ]
    if len(ack_foreign_keys) > 1:
        raise RuntimeError("alerts has duplicate acknowledged_by foreign keys")
    has_expected_ack_foreign_key = _has_acknowledged_by_foreign_key(ack_foreign_keys)
    if ack_foreign_keys and not has_expected_ack_foreign_key:
        raise RuntimeError(
            "alerts.acknowledged_by has an unexpected foreign key; refusing to "
            "replace it automatically"
        )

    missing_columns = {
        "acknowledged",
        "acknowledged_at",
        "acknowledged_by",
    } - columns
    needs_rebuild = bool(missing_columns) or not has_expected_ack_foreign_key

    if needs_rebuild:
        if "users" not in tables:
            raise RuntimeError(
                "Cannot add alerts.acknowledged_by foreign key because users is absent"
            )

        incoming_foreign_keys = [
            (table, foreign_key)
            for table in tables
            for foreign_key in inspector.get_foreign_keys(table)
            if foreign_key.get("referred_table") == "alerts"
        ]
        if incoming_foreign_keys:
            raise RuntimeError(
                "Refusing to rebuild alerts while another table references it"
            )

        triggers = (
            bind.exec_driver_sql(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'trigger' AND tbl_name = 'alerts'"
            )
            .scalars()
            .all()
        )
        if triggers:
            raise RuntimeError(
                "Refusing to rebuild alerts because it has SQLite triggers"
            )

        row_count_before = bind.execute(
            sa.text("SELECT count(*) FROM alerts")
        ).scalar_one()
        naming_convention = {
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s"
        }
        with op.batch_alter_table(
            "alerts", recreate="always", naming_convention=naming_convention
        ) as batch_op:
            for foreign_key in foreign_keys:
                batch_op.drop_constraint(foreign_key["name"], type_="foreignkey")
            if "acknowledged" not in columns:
                batch_op.add_column(
                    sa.Column(
                        "acknowledged",
                        sa.Boolean(),
                        nullable=True,
                        server_default=sa.false(),
                    )
                )
            if "acknowledged_at" not in columns:
                batch_op.add_column(
                    sa.Column(
                        "acknowledged_at", sa.DateTime(timezone=True), nullable=True
                    )
                )
            if "acknowledged_by" not in columns:
                batch_op.add_column(
                    sa.Column("acknowledged_by", sa.Integer(), nullable=True)
                )
            for foreign_key in foreign_keys:
                batch_op.create_foreign_key(
                    foreign_key["name"],
                    foreign_key["referred_table"],
                    foreign_key["constrained_columns"],
                    foreign_key["referred_columns"],
                    onupdate=foreign_key["on_update"],
                    ondelete=foreign_key["on_delete"],
                )
            if not any(
                "acknowledged_by" in foreign_key["constrained_columns"]
                for foreign_key in foreign_keys
            ):
                batch_op.create_foreign_key(
                    "fk_alerts_acknowledged_by_users",
                    "users",
                    ["acknowledged_by"],
                    ["id"],
                    ondelete="SET NULL",
                )

        row_count_after = bind.execute(
            sa.text("SELECT count(*) FROM alerts")
        ).scalar_one()
        if row_count_after != row_count_before:
            raise RuntimeError(
                "Alert row count changed during acknowledgement schema repair"
            )

    inspector = sa.inspect(bind)
    columns = {column["name"] for column in inspector.get_columns("alerts")}
    if not {"acknowledged", "created_at"}.issubset(columns):
        raise RuntimeError(
            "Cannot create ix_alerts_ack_time: required column is absent"
        )

    indexes = {
        index["name"]: index
        for index in inspector.get_indexes("alerts")
        if index.get("name")
    }
    ack_index = indexes.get("ix_alerts_ack_time")
    if ack_index and (
        ack_index.get("column_names") != ["acknowledged", "created_at"]
        or ack_index.get("unique", False)
    ):
        op.drop_index("ix_alerts_ack_time", table_name="alerts")
        ack_index = None
    if ack_index is None:
        op.create_index(
            "ix_alerts_ack_time",
            "alerts",
            ["acknowledged", "created_at"],
            unique=False,
        )

    violations = bind.exec_driver_sql("PRAGMA foreign_key_check(alerts)").all()
    if violations:
        raise RuntimeError("Foreign-key violations remain in alerts after repair")


def downgrade() -> None:
    # Keep acknowledgement values, constraints, and indexes on downgrade.
    # Restore a pre-upgrade backup if a full schema rollback is required.
    pass
