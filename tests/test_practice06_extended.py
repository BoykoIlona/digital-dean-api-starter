"""Extended negative, object-ownership, SQLi, and transactional tests for Practice 6."""
from datetime import datetime, timezone
import secrets
import jwt
import pytest

from app.db.connection import open_database, write_transaction
from app.practice06.bootstrap import assign_local_role, create_local_account
from app.practice06.config import SecuritySettings
from app.practice06.models import GradeCreate, Role
from app.practice06.policy import Forbidden, NotFound
from app.practice06.service import DeanService
from app.practice06.tokens import BadToken, issue_access_token, read_access_token
from app.schemas.user_account import UserCreate
from tests.practice06_support import PASSWORD, headers, p06_lab, p06_seed, p06_settings


def test_sql_injection_payloads_treated_as_literal_strings(p06_lab):
    client = p06_lab[0]
    admin_h = headers(p06_lab, "admin")
    manager_h = headers(p06_lab, "manager")

    sqli_login = client.post(
        "/api/v1/auth/login",
        json={"login": "admin' OR '1'='1", "password": PASSWORD},
    )
    assert sqli_login.status_code == 401

    sqli_course = client.post(
        "/api/v1/courses",
        headers=manager_h,
        json={"name": "Безпека'); DROP TABLE grade; --"},
    )
    assert sqli_course.status_code == 201
    assert sqli_course.json()["name"] == "Безпека'); DROP TABLE grade; --"

    users_list = client.get("/api/v1/users", headers=admin_h)
    assert users_list.status_code == 200
    assert len(users_list.json()) >= 8


def test_author_and_role_spoofing_in_request_bodies_rejected(p06_lab):
    client, _, ids, _ = p06_lab
    admin_h = headers(p06_lab, "admin")
    teacher_h = headers(p06_lab, "teacher_a")

    for bad_field in ("role", "role_id", "roles", "is_admin", "id", "salt"):
        res = client.post(
            "/api/v1/users",
            headers=admin_h,
            json={
                "name": "Spoof User",
                "email": f"spoof_{bad_field}@example.com",
                "login": f"spoof_{bad_field}",
                "password": PASSWORD,
                bad_field: 1,
            },
        )
        assert res.status_code == 422
        assert PASSWORD not in res.text
        assert "input" not in res.json()["detail"][0]

    assert client.put(f'/api/v1/courses/11/students/{ids["student_c"]}', headers=teacher_h).status_code == 200
    grade_spoof = client.post(
        "/api/v1/courses/11/grades",
        headers=teacher_h,
        json={"student_id": ids["student_c"], "grade": 91, "teacher_id": ids["teacher_b"]},
    )
    assert grade_spoof.status_code == 422


def test_service_rechecks_assignment_inside_write_transaction(p06_lab):
    _, path, ids, _ = p06_lab
    service = DeanService(path)

    with open_database(path) as con, write_transaction(con):
        con.execute(
            "DELETE FROM course_teacher WHERE course_id = 11 AND teacher_id = ?",
            (ids["teacher_a"],),
        )

    with pytest.raises(NotFound):
        service.create_grade(
            ids["teacher_a"],
            11,
            GradeCreate(student_id=ids["student_a"], grade=95),
        )


def test_bootstrap_creates_and_reassigns_single_role_atomically(p06_lab):
    _, path, _, _ = p06_lab
    created = create_local_account(
        path,
        UserCreate(
            name="Local Teacher",
            email="local.teach@example.com",
            login="local_teach",
            password=PASSWORD,
            status_id=1,
        ),
        Role.TEACHER,
    )
    assign_local_role(path, created.id, Role.MANAGER)
    with open_database(path) as con:
        roles = con.execute(
            "SELECT r.name FROM user_role ur JOIN role r ON r.id = ur.role_id WHERE ur.user_id = ?",
            (created.id,),
        ).fetchall()
    assert [r[0] for r in roles] == ["manager"]


def test_expired_and_wrong_key_tokens_rejected_with_401(p06_lab):
    client, _, ids, settings = p06_lab
    now = int(datetime.now(timezone.utc).timestamp())
    expired_claims = {
        "sub": str(ids["admin"]),
        "iss": settings.issuer,
        "aud": settings.audience,
        "iat": now - 901,
        "nbf": now - 901,
        "exp": now - 1,
        "jti": secrets.token_hex(16),
        "token_use": "access",
    }
    expired_token = jwt.encode(expired_claims, settings.key, algorithm="HS256", headers={"typ": "JWT"})
    with pytest.raises(BadToken):
        read_access_token(expired_token, settings)

    res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_token}"})
    assert res.status_code == 401
    assert res.headers.get("www-authenticate") == "Bearer"

    other_settings = SecuritySettings(secrets.token_bytes(32))
    foreign_token = issue_access_token(ids["admin"], other_settings)
    res2 = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {foreign_token}"})
    assert res2.status_code == 401


def test_pagination_applies_after_role_scoping(p06_lab):
    client = p06_lab[0]
    teacher_h = headers(p06_lab, "teacher_a")
    res = client.get("/api/v1/courses?limit=1&offset=0", headers=teacher_h)
    assert res.status_code == 200
    assert [c["id"] for c in res.json()] == [11]

    res_empty = client.get("/api/v1/courses?limit=1&offset=1", headers=teacher_h)
    assert res_empty.status_code == 200
    assert res_empty.json() == []
