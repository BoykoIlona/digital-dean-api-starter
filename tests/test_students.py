from uuid import uuid4
import pytest
from fastapi.testclient import TestClient
from app.api.students import get_student_repository
from app.main import app
from app.repositories.student_repository import StudentRepository


@pytest.fixture()
def client() -> TestClient:
    repo = StudentRepository()
    app.dependency_overrides[get_student_repository] = lambda: repo
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def test_create_and_get_student(client: TestClient) -> None:
    payload = {
        "full_name": "Ілона Бойко",
        "email": "ilona.boiko@student.edu.ua",
        "group_code": "КБ-21",
    }
    res = client.post("/api/v1/students", json=payload)
    assert res.status_code == 201
    data = res.json()
    assert data["full_name"] == "Ілона Бойко"
    assert data["email"] == "ilona.boiko@student.edu.ua"
    assert data["group_code"] == "КБ-21"
    student_id = data["id"]

    get_res = client.get(f"/api/v1/students/{student_id}")
    assert get_res.status_code == 200
    assert get_res.json()["id"] == student_id


def test_duplicate_email_returns_409(client: TestClient) -> None:
    payload = {
        "full_name": "Ілона Бойко",
        "email": "ilona.boiko@student.edu.ua",
        "group_code": "КБ-21",
    }
    first = client.post("/api/v1/students", json=payload)
    assert first.status_code == 201

    second = client.post(
        "/api/v1/students",
        json={
            "full_name": "Інший Студент",
            "email": "ILONA.BOIKO@student.edu.ua",
            "group_code": "КБ-22",
        },
    )
    assert second.status_code == 409


def test_list_and_filter_students(client: TestClient) -> None:
    client.post(
        "/api/v1/students",
        json={
            "full_name": "Ілона Бойко",
            "email": "ilona.boiko@student.edu.ua",
            "group_code": "КБ-21",
        },
    )
    client.post(
        "/api/v1/students",
        json={
            "full_name": "Тестовий Студент",
            "email": "test.student@student.edu.ua",
            "group_code": "КБ-22",
        },
    )

    all_res = client.get("/api/v1/students")
    assert all_res.status_code == 200
    assert len(all_res.json()) == 2

    filtered = client.get("/api/v1/students", params={"group_code": "КБ-21"})
    assert filtered.status_code == 200
    items = filtered.json()
    assert len(items) == 1
    assert items[0]["group_code"] == "КБ-21"


def test_update_student_and_empty_patch(client: TestClient) -> None:
    created = client.post(
        "/api/v1/students",
        json={
            "full_name": "Ілона Бойко",
            "email": "ilona.boiko@student.edu.ua",
            "group_code": "КБ-21",
        },
    ).json()
    student_id = created["id"]

    patch_res = client.patch(
        f"/api/v1/students/{student_id}",
        json={"group_code": "КБ-31"},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["group_code"] == "КБ-31"

    empty_res = client.patch(f"/api/v1/students/{student_id}", json={})
    assert empty_res.status_code == 422


def test_delete_student_and_not_found(client: TestClient) -> None:
    created = client.post(
        "/api/v1/students",
        json={
            "full_name": "Ілона Бойко",
            "email": "ilona.boiko@student.edu.ua",
            "group_code": "КБ-21",
        },
    ).json()
    student_id = created["id"]

    del_res = client.delete(f"/api/v1/students/{student_id}")
    assert del_res.status_code == 204

    del_again = client.delete(f"/api/v1/students/{student_id}")
    assert del_again.status_code == 404

    missing = client.get(f"/api/v1/students/{uuid4()}")
    assert missing.status_code == 404


def test_rejects_extra_fields(client: TestClient) -> None:
    res = client.post(
        "/api/v1/students",
        json={
            "full_name": "Ілона Бойко",
            "email": "ilona.boiko@student.edu.ua",
            "group_code": "КБ-21",
            "is_admin": True,
        },
    )
    assert res.status_code == 422