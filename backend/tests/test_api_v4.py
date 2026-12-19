from app.main import app
from fastapi.testclient import TestClient

client = TestClient(app)
GOOD = "10 allow tcp 10.0.1.0/24 10.0.2.10 443 trusted->cde\n20 deny any any any any any->any\n"


def test_meta_and_scenarios():
    assert client.get("/api/health").status_code == 200
    m = client.get("/api/meta").json()
    assert "version" in m
    sc = client.get("/api/scenarios").json()
    assert len(sc) >= 6


def test_lint_endpoint():
    r = client.post("/api/lint", json={"rules_text": GOOD})
    assert r.status_code == 200
    assert r.json()["summary"]["high"] == 0


def test_assess_and_runs():
    r = client.post("/api/assess", json={"rules_text": GOOD, "profile": "india_fintech"})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] in ("PASS", "FAIL")
    runs = client.get("/api/runs").json()
    assert len(runs) >= 1
