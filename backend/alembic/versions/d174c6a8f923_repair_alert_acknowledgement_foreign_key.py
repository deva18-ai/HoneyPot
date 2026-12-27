"""Repair alert acknowledgement constraints and index.

Revision ID: d174c6a8f923
Revises: 6bf92a71cd40
"""

from collections.abc import Sequence
from typing import TypedDict

import sqlalchemy as sa
from sqlalchemy.engine import Connection
from sqlalchemy.engine.interfaces import ReflectedForeignKeyConstraint
from sqlalchemy.engine.reflection import Inspector

from alembic import op

revision: str = "d174c6a8f923"
down_revision: str | Sequence[str] | None = "6bf92a71cd40"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


class ForeignKeyInfo(TypedDict):
    name: str
    constrained_columns: list[str]
    referred_table: str
    referred_columns: list[str]
    on_update: str
    on_delete: str


def _has_acknowledged_by_foreign_key(foreign_keys: list[ForeignKeyInfo]) -> bool:
    return any(
        foreign_key["constrained_columns"] == ["acknowledged_by"]
        and foreign_key["referred_table"] == "users"
        and foreign_key["referred_columns"] == ["id"]
        and foreign_key["on_delete"].upper() == "SET NULL"
        for foreign_key in foreign_keys
    )


def _sqlite_foreign_keys(
    bind: Connection, inspector: Inspector
) -> list[ForeignKeyInfo]:
    reflected = inspector.get_foreign_keys("alerts")
    grouped: dict[int, list[tuple[int, int, str, str, str, str, str]]] = {}
    for row in bind.exec_driver_sql("PRAGMA foreign_key_list(alerts)"):
        values = (
            int(row[0]),
            int(row[1]),
            str(row[2]),
            str(row[3]),
            str(row[4]),
            str(row[5]),
            str(row[6]),
        )
        grouped.setdefault(values[0], []).append(values)

    result: list[ForeignKeyInfo] = []
    for group in grouped.values():
        group.sort(key=lambda row: row[1])
        constrained_columns = [row[3] for row in group]
        referred_columns = [row[4] for row in group]
        referred_table = group[0][2]
        reflected_match: ReflectedForeignKeyConstraint | None = next(
            (
                foreign_key
                for foreign_key in reflected
                if foreign_key.get("constrained_columns") == constrained_columns
                and foreign_key.get("referred_table") == referred_table
                and foreign_key.get("referred_columns") == referred_columns
            ),
            None,
        )
        reflected_name: str | None = None
        if reflected_match is not None:
            candidate_name = reflected_match.get("name")
            if isinstance(candidate_name, str):
                reflected_name = candidate_name
        result.append(
            {
                "name": reflected_name
                or f"fk_alerts_{constrained_columns[0]}_{referred_table}",
                "constrained_columns": constrained_columns,
                "referred_table": referred_table,
                "referred_columns": referred_columns,
                "on_update": group[0][5],
                "on_delete": group[0][6],
            }
        )
    return result


def _postgresql_foreign_keys(inspector: Inspector) -> list[ForeignKeyInfo]:
    result: list[ForeignKeyInfo] = []
    for foreign_key in inspector.get_foreign_keys("alerts"):
        constrained_columns = foreign_key.get("constrained_columns") or []
        referred_columns = foreign_key.get("referred_columns") or []
        referred_table = foreign_key.get("referred_table")
        if not constrained_columns or not referred_columns or referred_table is None:
            continue
        name = foreign_key.get("name") or (
            f"fk_alerts_{constrained_columns[0]}_{referred_table}"
        )
        options = foreign_key.get("options") or {}
        result.append(
            {
                "name": name,
                "constrained_columns": constrained_columns,
                "referred_table": referred_table,
                "referred_columns": referred_columns,
                "on_update": str(options.get("onupdate") or "NO ACTION"),
                "on_delete": str(options.get("ondelete") or "NO ACTION"),
            }
        )
    return result


def _repair_index(bind: Connection) -> None:
    inspector = sa.inspect(bind)
    columns = {column["name"] for column in inspector.get_columns("alerts")}
    if not {"acknowledged", "created_at"}.issubset(columns):
        raise RuntimeError(
            "Cannot create ix_alerts_ack_time: a required column is absent"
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


def _repair_sqlite(bind: Connection, inspector: Inspector) -> None:
    tables = set(inspector.get_table_names())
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

    violations = bind.exec_driver_sql("PRAGMA foreign_key_check(alerts)").all()
    if violations:
        raise RuntimeError("Foreign-key violations remain in alerts after repair")


def _repair_postgresql(bind: Connection, inspector: Inspector) -> None:
    tables = set(inspector.get_table_names())
    if "users" not in tables:
        raise RuntimeError(
            "Cannot add alerts.acknowledged_by foreign key because users is absent"
        )

    columns = {column["name"] for column in inspector.get_columns("alerts")}
    missing_columns = {
        "acknowledged",
        "acknowledged_at",
        "acknowledged_by",
    } - columns
    if "acknowledged" in missing_columns:
        op.add_column(
            "alerts",
            sa.Column(
                "acknowledged",
                sa.Boolean(),
                nullable=True,
                server_default=sa.false(),
            ),
        )
    if "acknowledged_at" in missing_columns:
        op.add_column(
            "alerts",
            sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        )
    if "acknowledged_by" in missing_columns:
        op.add_column(
            "alerts", sa.Column("acknowledged_by", sa.Integer(), nullable=True)
        )

    foreign_keys = _postgresql_foreign_keys(sa.inspect(bind))
    ack_foreign_keys = [
        foreign_key
        for foreign_key in foreign_keys
        if "acknowledged_by" in foreign_key["constrained_columns"]
    ]
    if len(ack_foreign_keys) > 1:
        raise RuntimeError("alerts has duplicate acknowledged_by foreign keys")
    if ack_foreign_keys and not _has_acknowledged_by_foreign_key(ack_foreign_keys):
        op.drop_constraint(ack_foreign_keys[0]["name"], "alerts", type_="foreignkey")
        ack_foreign_keys = []
    if not ack_foreign_keys:
        op.create_foreign_key(
            "fk_alerts_acknowledged_by_users",
            "alerts",
            "users",
            ["acknowledged_by"],
            ["id"],
            ondelete="SET NULL",
        )

    invalid_reference = bind.execute(
        sa.text(
            "SELECT alerts.id FROM alerts "
            "LEFT JOIN users ON users.id = alerts.acknowledged_by "
            "WHERE alerts.acknowledged_by IS NOT NULL AND users.id IS NULL "
            "LIMIT 1"
        )
    ).first()
    if invalid_reference is not None:
        raise RuntimeError(
            "alerts contains acknowledged_by values that do not reference users.id"
        )


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "alerts" not in set(inspector.get_table_names()):
        return

    if bind.dialect.name == "sqlite":
        # pysqlite may otherwise issue DDL outside a physical transaction.
        raw_connection = bind.connection.driver_connection
        if not getattr(raw_connection, "in_transaction", False):
            bind.exec_driver_sql("BEGIN IMMEDIATE")
        _repair_sqlite(bind, sa.inspect(bind))
    elif bind.dialect.name == "postgresql":
        _repair_postgresql(bind, inspector)
    else:
        raise RuntimeError(
            f"Unsupported database dialect for alert repair: {bind.dialect.name}"
        )

    _repair_index(bind)


def downgrade() -> None:
    # Keep acknowledgement values, constraints, and indexes on downgrade.
    # Restore a pre-upgrade backup if a full schema rollback is required.
    pass
