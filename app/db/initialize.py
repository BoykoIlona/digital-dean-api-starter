"""Atomic and idempotent SQLite schema and lookup initialization."""
from pathlib import Path
import sqlite3

from app.db.connection import DB_PATH, open_database, write_transaction
from app.db.schema import DDL_STATEMENTS, ROLE_ROWS, STATUS_ROWS


def _assert_seed_integrity(
    connection: sqlite3.Connection,
    table_name: str,
    expected_rows: tuple[tuple[int, str], ...],
) -> None:
    cursor = connection.execute(f'SELECT id, name FROM "{table_name}" ORDER BY id ASC')
    stored_rows = tuple((int(item["id"]), str(item["name"])) for item in cursor.fetchall())
    if stored_rows != expected_rows:
        raise ValueError(f"unexpected lookup values in {table_name}")


def initialize_database(path: Path = DB_PATH) -> None:
    db_file = Path(path)
    db_file.parent.mkdir(parents=True, exist_ok=True)
    with open_database(db_file) as connection, write_transaction(connection):
        for statement in DDL_STATEMENTS:
            connection.execute(statement)
        for status_id, status_label in STATUS_ROWS:
            connection.execute(
                "INSERT INTO status(id, name) VALUES (?, ?) ON CONFLICT(id) DO NOTHING",
                (status_id, status_label),
            )
        for role_id, role_label in ROLE_ROWS:
            connection.execute(
                "INSERT INTO role(id, name) VALUES (?, ?) ON CONFLICT(id) DO NOTHING",
                (role_id, role_label),
            )
        _assert_seed_integrity(connection, "status", STATUS_ROWS)
        _assert_seed_integrity(connection, "role", ROLE_ROWS)


if __name__ == "__main__":
    initialize_database()
    print("Database initialized; no default accounts created.")
