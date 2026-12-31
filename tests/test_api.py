import pytest
from fastapi.testclient import TestClient

from minisiem import api
from minisiem.api import create_app

WRITE = {"X-MiniSIEM": "1"}


@pytest.fixture
def client(loaded, rules):
    return TestClient(create_app(loaded, rules), base_url="http://localhost")


def test_dashboard_and_headers(client):
    page = client.get("/")
    assert page.status_code == 200 and "Mini-SIEM" in page.text
    assert "default-src 'self'" in page.headers["content-security-policy"]
    for name in ("app.js", "style.css"):
        assert client.get(f"/static/{name}").status_code == 200
    assert client.get("/static/..%2fapi.py").status_code == 404


def test_search_and_paging(client):
    first = client.get("/api/events", params={"action": "login", "outcome": "failure", "limit": 10}).json()
    second = client.get("/api/events", params={"action": "login", "outcome": "failure", "limit": 10, "offset": 10}).json()
    assert first["total"] == second["total"] > 60
    assert not {e["id"] for e in first["events"]} & {e["id"] for e in second["events"]}


def test_investigation(client):
    number = client.get("/api/incidents").json()[0]["id"]
    assert client.patch(f"/api/incidents/{number}", json={"status": "investigating"}, headers=WRITE).status_code == 200
    assert client.post(f"/api/incidents/{number}/notes", json={"text": "Called the owner"}, headers=WRITE).status_code == 201
    done = client.patch(f"/api/incidents/{number}", json={"status": "closed", "verdict": "true_positive"}, headers=WRITE).json()
    assert done["status"] == "closed" and len(done["notes"]) == 3
    report = client.get(f"/api/incidents/{number}/report.md")
    assert "Called the owner" in report.text and "attachment" in report.headers["content-disposition"]


@pytest.mark.parametrize("path", ["999", "0", "-1", "99999999999999999999999"])
def test_unknown_incident(client, path):
    assert client.get(f"/api/incidents/{path}").status_code == 404


def test_bad_requests(client):
    assert client.patch("/api/incidents/1", json={"status": "closed"}, headers=WRITE).status_code == 422
    assert client.post("/api/incidents/1/notes", json={"text": ""}, headers=WRITE).status_code == 422
    assert client.get("/api/events?limit=100000").status_code == 422
    assert client.post("/api/ingest", content=b"what is this", headers=WRITE).status_code == 422
    assert client.post("/api/ingest?host=<x>", content=b"x", headers=WRITE).status_code == 422


def test_ingest(client):
    line = "2026-12-15T02:10:0{} web01 sshd[1]: Failed password for bob from 203.0.113.200 port 4000 ssh2"
    log = "\n".join(line.format(i) for i in range(6)).encode() + b"\n\xff\xfe junk"
    result = client.post("/api/ingest", content=log, headers=WRITE).json()
    assert (result["added"], result["skipped"], result["incidents"]) == (6, 1, 6)


def test_upload_limit(client, monkeypatch):
    monkeypatch.setattr(api, "MAX_UPLOAD", 10)
    assert client.post("/api/ingest", content=b"x" * 11, headers=WRITE).status_code == 413


def test_other_websites_cannot_write_or_read(client):
    assert client.post("/api/incidents/1/notes", json={"text": "x"}).status_code == 403
    assert client.get("/api/incidents", headers={"Host": "evil.example"}).status_code == 400


def test_password(loaded, rules):
    client = TestClient(create_app(loaded, rules, "a-long-test-password"), base_url="http://localhost")
    for path in ("/", "/static/app.js", "/api/incidents", "/api/incidents/1/report.md"):
        assert client.get(path).status_code == 401
        assert client.get(path, auth=("harsh", "wrong")).status_code == 401
        assert client.get(path, auth=("harsh", "a-long-test-password")).status_code == 200
    client.post("/api/incidents/1/notes", json={"text": "x"}, headers=WRITE, auth=("harsh", "a-long-test-password"))
    assert loaded.incident(1)["notes"][0]["author"] == "harsh"
