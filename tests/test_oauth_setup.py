from fastapi.testclient import TestClient
from app import main

def test_setup_requires_admin():
    assert TestClient(main.app).get("/admin/api/oauth/setup").status_code == 401

def test_setup_redacts_credentials(monkeypatch):
    monkeypatch.setenv("ENABLE_OSS_COMPAT_API", "false")
    monkeypatch.setattr(main, "connection_status", lambda: {
        "connected": True, "status": "connected", "plan_usage": True,
        "client_registered": True, "expires_at": 123,
        "access_token": "secret", "email": "private@example.com"
    })
    main.app.dependency_overrides[main.require_admin] = lambda: None
    try:
        r = TestClient(main.app).get("/admin/api/oauth/setup")
        assert r.status_code == 200
        assert r.headers["cache-control"] == "no-store"
        assert r.json()["plan_usage"] is True
        assert r.json()["compat_enabled"] is False
        assert "access_token" not in r.json()
        assert "email" not in r.json()
    finally:
        main.app.dependency_overrides.pop(main.require_admin, None)
