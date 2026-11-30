"""Additive and atomic migration of the completed practice 5 database."""
from pathlib import Path
import sqlite3

from app.db.connection import DB_PATH, open_database, write_transaction
from app.db.schema import ROLE_ROWS, STATUS_ROWS

REQUIRED_P5_TABLES = frozenset({"status", "user", "role", "user_role", "course", "grade"})
ADDED_TABLES = frozenset({"course_teacher", "course_student"})

STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS course_teacher (
        course_id INTEGER NOT NULL,
        teacher_id INTEGER NOT NULL,
        PRIMARY KEY (course_id, teacher_id),
        FOREIGN KEY (course_id) REFERENCES course(id) ON DELETE CASCADE,
        FOREIGN KEY (teacher_id) REFERENCES "user"(id) ON DELETE RESTRICT
    )""",
    """CREATE TABLE IF NOT EXISTS course_student (
        course_id INTEGER NOT NULL,
        student_id INTEGER NOT NULL,
        PRIMARY KEY (course_id, student_id),
        FOREIGN KEY (course_id) REFERENCES course(id) ON DELETE CASCADE,
        FOREIGN KEY (student_id) REFERENCES "user"(id) ON DELETE RESTRICT
    )""",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_p06_user_one_role ON user_role(user_id)",
    "CREATE INDEX IF NOT EXISTS ix_p06_teacher ON course_teacher(teacher_id)",
    "CREATE INDEX IF NOT EXISTS ix_p06_student ON course_student(student_id)",
)


def _check_lookup(connection: sqlite3.Connection, table_name: str, expected: tuple[tuple[int, str], ...]) -> None:
    rows = tuple(
        (int(row["id"]), str(row["name"]))
        for row in connection.execute(f'SELECT id, name FROM "{table_name}" ORDER BY id ASC').fetchall()
    )
    if rows != expected:
        raise ValueError(f"lookup mismatch in {table_name}")


def _validate_compatibility(connection: sqlite3.Connection, expected_tables: frozenset[str]) -> None:
    present = {
        str(row["name"])
        for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    }
    if not expected_tables.issubset(present):
        missing = sorted(expected_tables - present)
        raise ValueError(f"missing required tables: {', '.join(missing)}")

    _check_lookup(connection, "status", STATUS_ROWS)
    _check_lookup(connection, "role", ROLE_ROWS)

    duplicate_role = connection.execute(
        "SELECT user_id FROM user_role GROUP BY user_id HAVING COUNT(*) > 1 LIMIT 1"
    ).fetchone()
    if duplicate_role is not None:
        raise ValueError("multiple roles assigned to a single user")

    fk_errors = connection.execute("PRAGMA foreign_key_check").fetchall()
    if fk_errors:
        raise ValueError("foreign key integrity check failed")


def migrate_database(path: Path = DB_PATH) -> None:
    target = Path(path)
    if not target.exists():
        raise ValueError("database file does not exist")

    with open_database(target) as connection, write_transaction(connection):
        _validate_compatibility(connection, REQUIRED_P5_TABLES)
        for ddl in STATEMENTS:
            connection.execute(ddl)
        _validate_compatibility(connection, REQUIRED_P5_TABLES | ADDED_TABLES)


if __name__ == "__main__":
    migrate_database()
    print("Practical 6 migration completed")
