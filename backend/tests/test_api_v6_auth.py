import importlib

from fastapi.testclient import TestClient


def test_auth_required_when_key_set(monkeypatch, tmp_path):
    monkeypatch.setenv("SV_API_KEY", "secret123")
    monkeypatch.setenv("SV_DB_PATH", str(tmp_path / "t.db"))
    import app.main as main
    importlib.reload(main)
    c = TestClient(main.app)
    r = c.post("/api/lint", json={"rules_text": "10 deny any any any any any->any"})
    assert r.status_code == 401
    r2 = c.post(
        "/api/lint",
        headers={"X-API-Key": "secret123"},
        json={"rules_text": "10 deny any any any any any->any"},
    )
    assert r2.status_code == 200
    monkeypatch.delenv("SV_API_KEY", raising=False)
    importlib.reload(main)
