"""Extended security, integrity, and error-handling tests updated for Practice 6."""
import sqlite3
import pytest

from app.db.connection import open_database, write_transaction
from app.practice06.service import DeanService
from app.repositories.user_repository import UserRepository
from app.security.passwords import make_password_record, verify_password
from tests.practice05_support import (
    PASSWORD,
    PUBLIC_KEYS,
    account_data,
    account_database,
    account_repository,
)
from tests.practice06_support import headers, p06_lab, p06_seed, p06_settings


def test_identical_passwords_generate_unique_salts_and_records(p06_lab):
    client, path, _, _ = p06_lab
    admin_h = headers(p06_lab, "admin")
    first = client.post(
        "/api/v1/users",
        headers=admin_h,
        json={
            "name": "Студент Перший",
            "email": "first.student@example.com",
            "login": "first_student",
            "password": PASSWORD,
            "status_id": 1,
        },
    )
    second = client.post(
        "/api/v1/users",
        headers=admin_h,
        json={
            "name": "Студент Другий",
            "email": "second.student@example.com",
            "login": "second_student",
            "password": PASSWORD,
            "status_id": 1,
        },
    )
    assert first.status_code == 201 and second.status_code == 201
    assert set(first.json()) == PUBLIC_KEYS and set(second.json()) == PUBLIC_KEYS

    with open_database(path) as con:
        rows = con.execute(
            'SELECT password, salt FROM "user" WHERE id IN (?, ?) ORDER BY id',
            (first.json()["id"], second.json()["id"]),
        ).fetchall()
    assert len(rows) == 2
    assert rows[0]["salt"] != rows[1]["salt"]
    assert rows[0]["password"] != rows[1]["password"]


def test_password_preserves_leading_trailing_spaces_and_unicode():
    raw_secret = "  Пароль Ілони 2026!  "
    record, salt = make_password_record(raw_secret)
    assert verify_password(raw_secret, record, salt) is True
    assert verify_password(raw_secret.strip(), record, salt) is False
    assert verify_password(raw_secret.lower(), record, salt) is False


@pytest.mark.parametrize(
    "bad_record,bad_salt",
    [
        ("md5$1$0123456789abcdef0123456789abcdef", "a" * 32),
        ("pbkdf2_sha256$999999999$" + "a" * 64, "b" * 32),
        ("pbkdf2_sha256$600000$" + "A" * 64, "b" * 32),
        ("pbkdf2_sha256$600000$" + "a" * 63, "b" * 32),
        ("pbkdf2_sha256$600000$" + "a" * 64, "B" * 32),
        ("pbkdf2_sha256$600000$" + "a" * 64, "b" * 30),
        ("corrupted_value", "not_hex"),
    ],
)
def test_malformed_password_profile_rejected_safely(bad_record, bad_salt):
    assert verify_password(PASSWORD, bad_record, bad_salt) is False


def test_database_unavailable_returns_safe_500(p06_lab, tmp_path):
    from app.main import app
    from app.practice06.router import get_service

    client = p06_lab[0]
    broken_path = tmp_path / "missing_dir" / "uninitialized.sqlite3"
    broken_service = DeanService(broken_path)
    previous = app.dependency_overrides.get(get_service)
    app.dependency_overrides[get_service] = lambda: broken_service
    try:
        res = client.post("/api/v1/auth/login", json={"login": "admin", "password": PASSWORD})
        assert res.status_code == 500
        assert res.json() == {"detail": "database unavailable"}
        assert str(broken_path) not in res.text
        assert "sqlite" not in res.text.lower()
    finally:
        if previous is not None:
            app.dependency_overrides[get_service] = previous


def test_direct_sqlite_constraints_and_rollback(account_repository, account_database):
    s = account_repository.register_user(account_data("stud_sql", status_id=1))
    t = account_repository.register_user(account_data("teach_sql", status_id=1))
    with open_database(account_database) as con, write_transaction(con):
        con.execute("INSERT INTO course(id, name) VALUES (?, ?)", (10, "Криптографія"))
        con.execute(
            "INSERT INTO grade(student_id, teacher_id, course_id, grade) VALUES (?, ?, ?, ?)",
            (s.id, t.id, 10, 88),
        )

    with pytest.raises(sqlite3.IntegrityError):
        with open_database(account_database) as con, write_transaction(con):
            con.execute(
                "INSERT INTO grade(student_id, teacher_id, course_id, grade) VALUES (?, ?, ?, ?)",
                (s.id, t.id, 10, 95),
            )

    with pytest.raises(sqlite3.IntegrityError):
        with open_database(account_database) as con, write_transaction(con):
            con.execute("INSERT INTO course(id, name) VALUES (?, ?)", (20, "Мережі"))
            con.execute(
                "INSERT INTO grade(student_id, teacher_id, course_id, grade) VALUES (?, ?, ?, ?)",
                (s.id, t.id, 20, 105),
            )

    with open_database(account_database) as con:
        assert con.execute("SELECT COUNT(*) FROM course WHERE id = 20").fetchone()[0] == 0
        assert con.execute("SELECT grade FROM grade WHERE student_id = ? AND course_id = 10", (s.id,)).fetchone()[0] == 88
