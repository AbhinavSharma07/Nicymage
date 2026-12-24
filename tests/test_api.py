import pytest
from fastapi.testclient import TestClient

from nicymage import ai
from nicymage.api import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def analysis(monkeypatch):
    monkeypatch.setattr(ai, "generate_analysis", lambda vulnerabilities, risk: "patch openssl")


def test_scan_returns_report(tools):
    response = client.post("/scan", json={"image": "nginx:latest"})
    assert response.status_code == 200
    body = response.json()
    assert [(f["cve_id"], f["severity"], f["sources"]) for f in body.pop("findings")] == [
        ("CVE-2024-0001", "CRITICAL", ["trivy", "grype"]),
        ("CVE-2024-0003", "MEDIUM", ["grype"]),
        ("CVE-2024-0002", "LOW", ["trivy"]),
    ]
    assert body == {
        "image": "nginx:latest",
        "digest": "sha256:digest",
        "packages": 1,
        "vulnerabilities": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 1, "LOW": 1, "UNKNOWN": 0},
        "score": 67,
        "verdict": "HIGH",
        "ai_analysis": "patch openssl",
    }


def test_ai_unavailable(tools, monkeypatch):
    def fail(vulnerabilities, risk):
        raise ai.AIError("down")

    monkeypatch.setattr(ai, "generate_analysis", fail)
    response = client.post("/scan", json={"image": "nginx:latest"})
    assert response.status_code == 200
    assert response.json()["ai_analysis"] == "unavailable (down)"


def test_image_not_found(tools):
    tools["docker"] = RuntimeError("Error: No such object: nope")
    response = client.post("/scan", json={"image": "nope"})
    assert response.status_code == 502
    assert response.json()["detail"] == "Image not found locally: nope"


def test_history_supports_image_names_with_slashes(tools):
    image = "ghcr.io/owner/app:1.0"
    client.post("/scan", json={"image": image})
    records = client.get(f"/history/{image}").json()
    assert [record["verdict"] for record in records] == ["HIGH"]


def test_index_page():
    response = client.get("/")
    assert response.status_code == 200
    assert "scan-form" in response.text
