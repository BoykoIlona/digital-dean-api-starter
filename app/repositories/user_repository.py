"""SQLite repository for persistent user account lifecycle operations."""
from pathlib import Path
import sqlite3

from app.db.connection import open_database, write_transaction
from app.schemas.user_account import UserCreate, UserPublic
from app.security.passwords import make_password_record, verify_password


class UserNotFound(Exception):
    """No account with the requested id."""


class UserConflict(Exception):
    """The canonical login or email is already used."""


class UserReferenced(Exception):
    """Academic records prohibit physical deletion."""


class UserRepository:
    def __init__(self, database_path: Path):
        self.database_path = Path(database_path)

    def register_user(self, data: UserCreate) -> UserPublic:
        password_hash, salt_hex = make_password_record(data.password.get_secret_value())
        with open_database(self.database_path) as connection, write_transaction(connection):
            try:
                cursor = connection.execute(
                    'INSERT INTO "user"(name, email, login, password, salt, status_id) '
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        data.name,
                        data.email,
                        data.login,
                        password_hash,
                        salt_hex,
                        data.status_id,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise UserConflict("user already exists") from exc
            created_id = int(cursor.lastrowid)
        return UserPublic(
            id=created_id,
            name=data.name,
            email=data.email,
            login=data.login,
            status_id=data.status_id,
        )

    def delete_user(self, user_id: int) -> None:
        with open_database(self.database_path) as connection, write_transaction(connection):
            existing = connection.execute(
                'SELECT id FROM "user" WHERE id = ?',
                (user_id,),
            ).fetchone()
            if existing is None:
                raise UserNotFound("user not found")

            linked_grade = connection.execute(
                "SELECT 1 FROM grade WHERE student_id = ? OR teacher_id = ? LIMIT 1",
                (user_id, user_id),
            ).fetchone()
            if linked_grade is not None:
                raise UserReferenced("user has grade references")

            try:
                connection.execute('DELETE FROM "user" WHERE id = ?', (user_id,))
            except sqlite3.IntegrityError as exc:
                raise UserReferenced("user has grade references") from exc

    def block_user(self, user_id: int) -> UserPublic:
        with open_database(self.database_path) as connection, write_transaction(connection):
            cursor = connection.execute(
                'UPDATE "user" SET status_id = 2 WHERE id = ?',
                (user_id,),
            )
            if cursor.rowcount == 0:
                raise UserNotFound("user not found")

            updated = connection.execute(
                'SELECT id, name, email, login, status_id FROM "user" WHERE id = ?',
                (user_id,),
            ).fetchone()
            if updated is None:
                raise UserNotFound("user not found")

            return UserPublic(
                id=int(updated["id"]),
                name=str(updated["name"]),
                email=str(updated["email"]),
                login=str(updated["login"]),
                status_id=int(updated["status_id"]),
            )

    def login(self, login: str, password: str) -> bool:
        with open_database(self.database_path) as connection:
            account = connection.execute(
                'SELECT password, salt, status_id FROM "user" WHERE login = ?',
                (login,),
            ).fetchone()
            if account is None:
                return False
            password_matches = verify_password(
                password,
                account["password"],
                account["salt"],
            )
            is_active = int(account["status_id"]) == 1
            return bool(password_matches and is_active)
