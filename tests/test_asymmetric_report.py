"""Ці тести не потребують готових або вигаданих вимірювань."""
import pytest
from pydantic import ValidationError
from fastapi import HTTPException
from fastapi.testclient import TestClient
from fastapi import FastAPI
from app.api.asymmetric_lab import router as legacy_router
legacy_app = FastAPI()
from app.api.students import router as students_router
legacy_app.include_router(legacy_router)
legacy_app.include_router(students_router)
@legacy_app.get("/health")
def _health(): return {"status": "ok"}
app = legacy_app
from app.api import asymmetric_lab as lab
from app.schemas.asymmetric_report import Experiment

ROUTE = "/api/v1/lab/crypto/asymmetric-benchmark-results"


def test_missing_report_reader(tmp_path, monkeypatch):
    monkeypatch.setattr(lab, "REPORT_PATH", tmp_path / "absent.json")
    with pytest.raises(HTTPException) as error:
        lab.load_report()
    assert error.value.status_code == 404
    assert error.value.detail == "benchmark report not found"


@pytest.mark.parametrize("raw", [b"{", b'{"x":1,"x":2}', b'{"x":NaN}', b"{}"])
def test_invalid_report_reader(tmp_path, monkeypatch, raw):
    path = tmp_path / "bad.json"
    path.write_bytes(raw)
    monkeypatch.setattr(lab, "REPORT_PATH", path)
    with pytest.raises(HTTPException) as error:
        lab.load_report()
    assert error.value.status_code == 500
    assert error.value.detail == "benchmark report invalid"


def test_route_registered_in_legacy_router():
    paths = app.openapi()["paths"]
    assert ROUTE in paths
    assert "get" in paths[ROUTE]


def test_api_missing_report(tmp_path, monkeypatch):
    monkeypatch.setattr(lab, "REPORT_PATH", tmp_path / "absent.json")
    response = TestClient(app).get(ROUTE)
    assert response.status_code == 404
    assert response.json() == {"detail": "benchmark report not found"}


def test_api_invalid_report(tmp_path, monkeypatch):
    path = tmp_path / "bad.json"
    path.write_bytes(b"not json")
    monkeypatch.setattr(lab, "REPORT_PATH", path)
    response = TestClient(app).get(ROUTE)
    assert response.status_code == 500
    assert response.json() == {"detail": "benchmark report invalid"}


@pytest.mark.parametrize("value", [True, 5.0, "5"])
def test_metadata_requires_exact_integer(value):
    metadata = dict(
        series=value, operations_per_series=20, warmup=10, keygen_runs=5,
        direct_payload_bytes=64, hybrid_sizes_bytes=[1024, 65536, 1048576],
        source_commit="0" * 40, created_at_utc="2026-10-07T00:00:00Z",
    )
    with pytest.raises(ValidationError):
        Experiment.model_validate(metadata)


def test_report_limit(tmp_path, monkeypatch):
    path = tmp_path / "oversize.json"
    path.write_bytes(b"x" * (lab.MAX_REPORT_BYTES + 1))
    monkeypatch.setattr(lab, "REPORT_PATH", path)
    with pytest.raises(HTTPException) as error:
        lab.load_report()
    assert error.value.status_code == 500
    assert error.value.detail == "benchmark report invalid"

# Add your own tests for valid measured report, duplicate result tuples,
# missing coverage, false correctness checks, numeric types/NaN/Inf,
# variant, report limit, no benchmark call and regressions of practicals 1/2.


import json
from app.schemas.asymmetric_report import EXPECTED_SPKI_DER_BYTES, validate_complete_report
from app.security.asymmetric.profiles import KEY_PROFILES, PROFILES, expected_ciphertext_bytes
from benchmarks import asymmetric_benchmark


def _valid_report() -> dict:
    keygen = [{"key_profile": kp, "runs": 5, "median_ns": 100000.0, "iqr_ns": 5000.0, "public_key_der_bytes": EXPECTED_SPKI_DER_BYTES[kp]} for kp in KEY_PROFILES]
    results, checks = [], []
    for p, spec in PROFILES.items():
        for sz in spec.sizes:
            for op in ("encrypt", "decrypt"):
                tp = None if spec.group == "direct" else float((sz * 1_000_000_000) / ((2**20) * 250000.0))
                results.append({"profile": p, "group": spec.group, "operation": op, "payload_bytes": sz, "series": 5, "operations_per_series": 20, "median_ns": 250000.0, "iqr_ns": 1000.0, "ciphertext_bytes": expected_ciphertext_bytes(p, sz), "throughput_mib_s": tp})
        for c in ("roundtrip", "wrong_key", "tamper", "wrong_context"):
            checks.append({"profile": p, "name": c, "passed": True})
        if spec.group == "direct":
            checks.append({"profile": p, "name": "oaep_boundary", "passed": True})
    return {"schema_version": 1, "experiment": {"series": 5, "operations_per_series": 20, "warmup": 10, "keygen_runs": 5, "direct_payload_bytes": 64, "hybrid_sizes_bytes": [1024, 65536, 1048576], "source_commit": "a" * 40, "created_at_utc": "2026-11-26T12:00:00Z"}, "environment": {"python": "3.14.2", "cryptography": "48.0.1", "openssl": "OpenSSL 4.0.1", "os": "Linux 6.8.0", "cpu": "x86_64"}, "key_generation": keygen, "results": results, "checks": checks}


def test_valid_report_and_variant_3_summary(tmp_path, monkeypatch):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(_valid_report()), encoding="utf-8")
    monkeypatch.setattr(lab, "REPORT_PATH", path)
    monkeypatch.setattr(asymmetric_benchmark, "run_experiment", lambda: (_ for _ in ()).throw(AssertionError("no run")))
    resp = TestClient(app).get(ROUTE)
    assert resp.status_code == 200
    assert resp.json()["summary"] == {"key_profiles_count": 4, "results_count": 22, "checks_count": 22, "all_checks_passed": True}


def test_false_check_preserved(tmp_path, monkeypatch):
    data = _valid_report()
    data["checks"][0]["passed"] = False
    path = tmp_path / "report.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(lab, "REPORT_PATH", path)
    resp = TestClient(app).get(ROUTE)
    assert resp.status_code == 200
    assert resp.json()["checks"][0]["passed"] is False
    assert resp.json()["summary"]["all_checks_passed"] is False


def test_regressions_practicals_1_and_2():
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    st = client.post("/api/v1/students", json={"full_name": "Тест", "email": "reg3@student.edu.ua", "group_code": "223", "academic_status": "active"})
    assert st.status_code == 201
