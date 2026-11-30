"""Trusted LOCAL provisioning utility for synthetic lab accounts, never an HTTP API."""
import argparse
from getpass import getpass
from pathlib import Path
import sqlite3

from app.db.connection import DB_PATH, open_database, write_transaction
from app.repositories.user_repository import UserConflict
from app.schemas.user_account import UserCreate, UserPublic
from app.security.passwords import make_password_record
from .models import Role


def create_local_account(path: Path, data: UserCreate, role: Role) -> UserPublic:
    if not isinstance(role, Role):
        raise ValueError("invalid role")
    if data.status_id != 1:
        raise ValueError("local bootstrap requires active status")

    password_hash, salt_hex = make_password_record(data.password.get_secret_value())
    with open_database(path) as connection, write_transaction(connection):
        role_row = connection.execute(
            "SELECT id FROM role WHERE name = ?",
            (role.value,),
        ).fetchone()
        if role_row is None:
            raise ValueError("unknown role")
        role_id = int(role_row["id"])

        try:
            cursor = connection.execute(
                'INSERT INTO "user"(name, email, login, password, salt, status_id) '
                "VALUES (?, ?, ?, ?, ?, 1)",
                (data.name, data.email, data.login, password_hash, salt_hex),
            )
        except sqlite3.IntegrityError as exc:
            raise UserConflict("user already exists") from exc

        user_id = int(cursor.lastrowid)
        connection.execute(
            "INSERT INTO user_role(user_id, role_id) VALUES (?, ?)",
            (user_id, role_id),
        )

    return UserPublic(
        id=user_id,
        name=data.name,
        email=data.email,
        login=data.login,
        status_id=1,
    )


def assign_local_role(path: Path, user_id: int, role: Role) -> None:
    if type(user_id) is not int or user_id <= 0:
        raise ValueError("user_id must be positive")
    if not isinstance(role, Role):
        raise ValueError("invalid role")

    with open_database(path) as connection, write_transaction(connection):
        user_row = connection.execute(
            'SELECT id FROM "user" WHERE id = ?',
            (user_id,),
        ).fetchone()
        if user_row is None:
            raise ValueError("user not found")

        role_row = connection.execute(
            "SELECT id FROM role WHERE name = ?",
            (role.value,),
        ).fetchone()
        if role_row is None:
            raise ValueError("unknown role")

        connection.execute("DELETE FROM user_role WHERE user_id = ?", (user_id,))
        connection.execute(
            "INSERT INTO user_role(user_id, role_id) VALUES (?, ?)",
            (user_id, int(role_row["id"])),
        )


def main():
    parser = argparse.ArgumentParser(description="LOCAL synthetic-account provisioning")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("--login", required=True)
    create.add_argument("--name", required=True)
    create.add_argument("--email", required=True)
    create.add_argument("--role", required=True, choices=[r.value for r in Role])
    assign = commands.add_parser("assign-role")
    assign.add_argument("--user-id", type=int, required=True)
    assign.add_argument("--role", required=True, choices=[r.value for r in Role])
    args = parser.parse_args()
    if args.command == "create":
        password = getpass("Synthetic account password: ")
        if password != getpass("Repeat password: "):
            parser.error("password confirmation mismatch")
        data = UserCreate(name=args.name, email=args.email, login=args.login,
                          password=password, status_id=1)
        result = create_local_account(DB_PATH, data, Role(args.role))
        print(f"Created synthetic account id={result.id}")
    else:
        if args.user_id <= 0:
            parser.error("user id must be positive")
        assign_local_role(DB_PATH, args.user_id, Role(args.role))
        print("Local role assignment completed")


if __name__ == "__main__":
    main()
