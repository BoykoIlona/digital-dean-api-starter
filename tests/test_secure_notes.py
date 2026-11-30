import json
from pathlib import Path
from uuid import UUID, uuid4
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from app.api.crypto_lab import get_report_path
from app.api.secure_notes import get_note_repository, get_process_key
from app.api.students import get_student_repository
from fastapi import FastAPI
from app.api.secure_notes import router as legacy_router
from app.api.students import router as students_router
from app.api.crypto_lab import router as crypto_router
legacy_app = FastAPI()
legacy_app.include_router(legacy_router)
legacy_app.include_router(students_router)
legacy_app.include_router(crypto_router)
app = legacy_app
from app.repositories.secure_note_repository import SecureNoteRepository
from app.repositories.student_repository import StudentRepository
from app.schemas.secure_note import NoteCreate
from app.security.keys import create_process_key


@pytest.fixture()
def env():
    student_repo = StudentRepository()
    note_repo = SecureNoteRepository()
    process_key = create_process_key()

    app.dependency_overrides[get_student_repository] = lambda: student_repo
    app.dependency_overrides[get_note_repository] = lambda: note_repo
    app.dependency_overrides[get_process_key] = lambda: process_key

    with TestClient(app) as client:
        yield client, student_repo, note_repo, process_key

    app.dependency_overrides.clear()


def _create_student(client: TestClient, email: str = "ilona.boiko@student.edu.ua") -> str:
    res = client.post(
        "/api/v1/students",
        json={
            "full_name": "Ілона Бойко",
            "email": email,
            "group_code": "КБ-21",
            "academic_status": "active",
        },
    )
    assert res.status_code == 201
    return res.json()["id"]


@pytest.mark.parametrize(
    "text",
    [
        "a",
        "a" * 4096,
        "  текст  ",
    ],
)
def test_accepted_text_is_preserved(text: str) -> None:
    model = NoteCreate(text=text)
    assert model.text == text


@pytest.mark.parametrize(
    "payload",
    [
        {"text": ""},
        {"text": "   \n\t  "},
        {"text": "a" * 4097},
        {"text": "і" * 2049},
        {"text": 123},
        {"text": "valid", "key": "secret"},
    ],
)
def test_invalid_note_input(payload: dict) -> None:
    with pytest.raises(ValidationError):
        NoteCreate(**payload)


def test_unknown_student_is_not_found(env) -> None:
    client, _, _, _ = env
    missing_id = uuid4()
    post_res = client.post(
        f"/api/v1/students/{missing_id}/secure-notes",
        json={"text": "Службова примітка"},
    )
    assert post_res.status_code == 404

    get_res = client.get(f"/api/v1/students/{missing_id}/secure-notes/{uuid4()}")
    assert get_res.status_code == 404


def test_note_api_and_internal_storage(env) -> None:
    client, _, note_repo, _ = env
    student_id = _create_student(client)
    other_student_id = _create_student(client, email="other.student@student.edu.ua")
    secret_text = "  Індивідуальний план погоджено  "

    create_res = client.post(
        f"/api/v1/students/{student_id}/secure-notes",
        json={"text": secret_text},
    )
    assert create_res.status_code == 201
    created = create_res.json()
    assert set(created.keys()) == {"id", "student_id", "algorithm"}
    assert created["student_id"] == student_id
    assert created["algorithm"] == "AES-256-GCM"

    note_id = UUID(created["id"])
    envelope = note_repo.get_by_id(note_id)
    assert envelope is not None
    assert not hasattr(envelope, "text")
    assert not hasattr(envelope, "key")
    assert len(envelope.nonce) == 12
    assert len(envelope.tag) == 16
    assert secret_text.encode("utf-8") not in envelope.ciphertext

    read_res = client.get(f"/api/v1/students/{student_id}/secure-notes/{note_id}")
    assert read_res.status_code == 200
    assert read_res.json() == {
        "id": str(note_id),
        "student_id": student_id,
        "algorithm": "AES-256-GCM",
        "text": secret_text,
    }

    foreign_res = client.get(
        f"/api/v1/students/{other_student_id}/secure-notes/{note_id}"
    )
    assert foreign_res.status_code == 404


def test_damaged_note_is_rejected_without_plaintext(env) -> None:
    client, _, note_repo, _ = env
    student_id = _create_student(client)
    secret_text = "Конфіденційна примітка"

    create_res = client.post(
        f"/api/v1/students/{student_id}/secure-notes",
        json={"text": secret_text},
    )
    note_id = UUID(create_res.json()["id"])
    envelope = note_repo.get_by_id(note_id)
    assert envelope is not None

    envelope.ciphertext = bytes([envelope.ciphertext[0] ^ 1]) + envelope.ciphertext[1:]
    damaged_res = client.get(f"/api/v1/students/{student_id}/secure-notes/{note_id}")
    assert damaged_res.status_code == 500
    assert damaged_res.json() == {"detail": "Protected note unavailable"}
    assert secret_text not in damaged_res.text


def test_nonce_limit_rejects_only_new_writes() -> None:
    student_repo = StudentRepository()
    note_repo = SecureNoteRepository()
    limited_key = create_process_key(limit=2)

    app.dependency_overrides[get_student_repository] = lambda: student_repo
    app.dependency_overrides[get_note_repository] = lambda: note_repo
    app.dependency_overrides[get_process_key] = lambda: limited_key

    try:
        with TestClient(app) as client:
            student_id = _create_student(client)

            r1 = client.post(
                f"/api/v1/students/{student_id}/secure-notes",
                json={"text": "Перша примітка"},
            )
            r2 = client.post(
                f"/api/v1/students/{student_id}/secure-notes",
                json={"text": "Друга примітка"},
            )
            assert r1.status_code == 201
            assert r2.status_code == 201

            r3 = client.post(
                f"/api/v1/students/{student_id}/secure-notes",
                json={"text": "Третя примітка"},
            )
            assert r3.status_code == 503
            assert r3.json() == {"detail": "Protected note unavailable"}

            read_old = client.get(
                f"/api/v1/students/{student_id}/secure-notes/{r1.json()['id']}"
            )
            assert read_old.status_code == 200
            assert read_old.json()["text"] == "Перша примітка"
    finally:
        app.dependency_overrides.clear()


def test_benchmark_report_reader(tmp_path: Path) -> None:
    missing_path = tmp_path / "missing.json"
    app.dependency_overrides[get_report_path] = lambda: missing_path
    try:
        with TestClient(app) as client:
            res_404 = client.get("/api/v1/lab/crypto/benchmark-results")
            assert res_404.status_code == 404
            assert res_404.json() == {"detail": "Benchmark results unavailable"}
    finally:
        app.dependency_overrides.clear()

    broken_path = tmp_path / "broken.json"
    broken_path.write_text("{not-valid-json", encoding="utf-8")
    app.dependency_overrides[get_report_path] = lambda: broken_path
    try:
        with TestClient(app) as client:
            res_500 = client.get("/api/v1/lab/crypto/benchmark-results")
            assert res_500.status_code == 500
            assert res_500.json() == {"detail": "Benchmark results unavailable"}
    finally:
        app.dependency_overrides.clear()

    valid_path = tmp_path / "report.json"
    sample_report = {
        "schema_version": 1,
        "environment": {"python_version": "3.12"},
        "parameters": {"series": 5},
        "results": [
            {
                "backend": "cryptography",
                "algorithm": "AES-256-GCM",
                "size_bytes": 1024,
                "operation": "seal",
                "median_ns": 1200.0,
                "iqr_ns": 50.0,
                "throughput_mib_s": 813.8,
            }
        ],
    }
    valid_path.write_text(json.dumps(sample_report), encoding="utf-8")
    app.dependency_overrides[get_report_path] = lambda: valid_path
    try:
        with TestClient(app) as client:
            res_200 = client.get("/api/v1/lab/crypto/benchmark-results")
            assert res_200.status_code == 200
            assert res_200.json()["schema_version"] == 1
    finally:
        app.dependency_overrides.clear()


def test_variant_3_list_note_metadata(env) -> None:
    client, _, _, _ = env
    student_a = _create_student(client, email="ilona.a@student.edu.ua")
    student_b = _create_student(client, email="ilona.b@student.edu.ua")

    n1 = client.post(
        f"/api/v1/students/{student_a}/secure-notes",
        json={"text": "Секрет А1"},
    ).json()
    n2 = client.post(
        f"/api/v1/students/{student_a}/secure-notes",
        json={"text": "Секрет А2"},
    ).json()
    client.post(
        f"/api/v1/students/{student_b}/secure-notes",
        json={"text": "Секрет Б1"},
    )

    list_res = client.get(f"/api/v1/students/{student_a}/secure-notes")
    assert list_res.status_code == 200
    items = list_res.json()
    assert len(items) == 2
    assert items == [
        {"id": n1["id"], "student_id": student_a, "algorithm": "AES-256-GCM"},
        {"id": n2["id"], "student_id": student_a, "algorithm": "AES-256-GCM"},
    ]
    for item in items:
        assert "text" not in item
        assert "ciphertext" not in item
        assert "nonce" not in item
        assert "tag" not in item

    missing_res = client.get(f"/api/v1/students/{uuid4()}/secure-notes")
    assert missing_res.status_code == 404