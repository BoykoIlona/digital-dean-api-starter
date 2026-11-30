"""Updated HTTP checks confirming legacy Practice 5 unauthenticated routes are replaced in 0.6.0."""
import pytest
from app.main import app
from tests.practice06_support import PASSWORD, p06_lab, p06_seed, p06_settings, headers


def test_routes_upgraded_to_practice06():
    paths = app.openapi()["paths"]
    assert app.version == "0.6.0"
    assert "post" in paths.get("/api/v1/auth/login", {})
    assert "get" in paths.get("/api/v1/auth/me", {})
    assert "post" in paths.get("/api/v1/users", {})
    assert "patch" in paths.get("/api/v1/users/{user_id}/block", {})
    assert "delete" not in paths.get("/api/v1/users/{user_id}", {})
    assert "get" in paths.get("/health", {})
    assert "/api/v1/students" not in paths
    assert "/api/v1/lab/crypto/hash-benchmark-results" not in paths


@pytest.mark.parametrize("login,expected_status", [("admin", 200), ("student_a", 200)])
def test_login_returns_bearer_token_for_active_user(p06_lab, login, expected_status):
    client = p06_lab[0]
    res = client.post("/api/v1/auth/login", json={"login": login, "password": PASSWORD})
    assert res.status_code == expected_status
    body = res.json()
    assert set(body) == {"access_token", "token_type", "expires_in"}
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 900


def test_wrong_unknown_and_sql_like_credentials_return_401(p06_lab):
    client = p06_lab[0]
    for login, password in [
        ("student_a", "Wrong password 06!"),
        ("unknown_student", PASSWORD),
        ("' OR 1=1 --", PASSWORD),
    ]:
        res = client.post("/api/v1/auth/login", json={"login": login, "password": password})
        assert res.status_code == 401
        assert res.headers.get("www-authenticate") == "Bearer"
        assert res.json() == {"detail": "authentication required"}


def test_malformed_json_error_does_not_echo_password(p06_lab):
    client = p06_lab[0]
    secret = "Synthetic parser marker 06"
    res = client.post(
        "/api/v1/auth/login",
        content='{"login":"student_a","password":"' + secret + '"',
        headers={"Content-Type": "application/json"},
    )
    assert res.status_code == 422
    assert secret not in res.text
