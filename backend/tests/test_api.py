from app.main import app
from fastapi.testclient import TestClient

client = TestClient(app)

GOOD = "10 allow tcp 10.0.1.0/24 10.0.2.10 443 trusted->cde\n20 deny any any any any any->any\n"
BAD = "10 allow tcp any any 22 untrusted->trusted\n20 allow tcp 10.0.1.0/24 10.0.2.10 443 untrusted->cde\n"


def test_health():
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_assess_good_rules_pass():
    r = client.post("/api/assess", json={"rules_text": GOOD, "cde_zone": "cde"})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] in ("PASS", "FAIL")
    assert body["summary"]["firewall_findings_high_severity"] == 0


def test_assess_bad_rules_fail():
    r = client.post("/api/assess", json={"rules_text": BAD, "cde_zone": "cde"})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "FAIL"
    assert body["summary"]["firewall_findings_high_severity"] >= 1


def test_rejects_invalid_rules():
    r = client.post("/api/assess", json={"rules_text": "nonsense line"})
    assert r.status_code == 400


def test_rejects_oversized_rules():
    r = client.post("/api/assess", json={"rules_text": "x" * 210000})
    assert r.status_code == 422
