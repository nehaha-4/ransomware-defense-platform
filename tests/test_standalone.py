"""End-to-end check of the one-click standalone mode: SQLite, folder detector, roles."""

import os

import pytest


@pytest.fixture
def standalone(monkeypatch, tmp_path):
    watch = tmp_path / "watch"
    watch.mkdir()
    monkeypatch.setenv("RDP_STANDALONE", "1")
    monkeypatch.setenv("RDP_AUTH_REQUIRED", "1")
    monkeypatch.setenv("RDP_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'rdp.db'}")
    monkeypatch.setenv("RDP_FS_WATCH_PATH", str(watch))
    from fastapi.testclient import TestClient

    from services.api.app import standalone as sa
    from services.api.app.main import app
    from services.api.app.settings import reset_settings_cache

    reset_settings_cache()
    worker = sa.FolderDetectionWorker(interval=3600)
    monkeypatch.setattr(sa, "WORKER", worker)
    import services.api.app.main as main

    monkeypatch.setattr(main, "WORKER", worker)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client, worker, watch
    worker.stop()
    reset_settings_cache()


def _login(client, username, password):
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def test_login_and_roles(standalone):
    client, _worker, _watch = standalone
    assert client.get("/api/risk/events").status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    admin = _login(client, "admin", "Admin@123")
    user = _login(client, "analyst", "User@123")
    assert client.get("/api/auth/me", headers=user).json()["role"] == "user"
    assert client.get("/api/audit-logs", headers=user).status_code == 403
    assert client.get("/api/audit-logs", headers=admin).status_code == 200
    assert client.post("/api/scanner/simulate", headers=user).status_code == 403
    created = client.post("/api/auth/users", headers=admin, json={"username": "student", "password": "Password1", "role": "user"})
    assert created.status_code == 200
    _login(client, "student", "Password1")


def test_folder_detection_end_to_end(standalone):
    client, worker, watch = standalone
    admin = _login(client, "admin", "Admin@123")
    (watch / "notes.txt").write_text("ordinary text\n" * 100)
    assert client.post("/api/scanner/simulate?files=6", headers=admin).status_code == 200
    created = worker.run_once()
    assert len(created) == 1
    assert worker.run_once() == []  # the same files are not reported twice

    risks = client.get("/api/risk/events", headers=admin).json()
    assert risks["available"] is True
    event = risks["items"][0]
    assert event["risk"] >= 75
    assert "ransom_note_detected" in event["contributing_signals"]

    entropy = client.get("/api/file-entropy", headers=admin).json()
    assert entropy["available"] is True
    assert len(entropy["items"]) >= 8

    cases = client.get("/api/response/center/cases", headers=admin).json()
    assert cases["items"], "a dry-run response case should be opened for a high-risk finding"
    assert client.get("/api/file-events", headers=admin).json()["available"] is True
    assert client.get("/api/host-events", headers=admin).json()["available"] is True
    assert client.get("/health/dependencies").json()["mode"] == "standalone"


def test_uploaded_file_becomes_live_detection(standalone):
    client, _worker, _watch = standalone
    user = _login(client, "analyst", "User@123")
    clean = client.post(
        "/api/scanner/file?filename=notes.txt",
        content=b"Weekly status: everything on track.\n" * 50,
        headers={**user, "Content-Type": "application/octet-stream"},
    ).json()
    assert clean["recorded"] is True and clean["risk_event_id"] is None and clean["uploaded_by"] == "analyst"

    suspicious = client.post(
        "/api/scanner/file?filename=budget.xlsx.locked",
        content=os.urandom(40_000),
        headers={**user, "Content-Type": "application/octet-stream"},
    ).json()
    assert suspicious["risk"] >= 75 and suspicious["risk_event_id"]
    events = client.get("/api/risk/events", headers=user).json()["items"]
    match = next(item for item in events if item["id"] == suspicious["risk_event_id"])
    assert "Live Scanner upload by analyst" in (match.get("explanation") or "")
    files = client.get("/api/file-entropy?limit=50", headers=user)
    assert files.status_code == 200
    # Scanning the same bytes again is a new observation and a new detection.
    again = client.post(
        "/api/scanner/file?filename=budget.xlsx.locked",
        content=os.urandom(40_000),
        headers={**user, "Content-Type": "application/octet-stream"},
    ).json()
    assert again["risk_event_id"] and again["risk_event_id"] != suspicious["risk_event_id"]


def test_ai_negotiation_accepts_custom_scenario():
    from rdp_common.settings import load_config
    from services.api.app.negotiation.models import ScenarioSummary
    from services.api.app.negotiation.service import NegotiationService, StartRequest
    from services.api.app.negotiation.store import get_store

    class StubLlm:
        def ensure_ready(self):
            return "stub-model"

        def complete_json(self, messages, **_kwargs):
            return {"message": "Pay up."}

    scenario = ScenarioSummary(
        source="custom", title="College exam week", host_id="WEST-SRV-01", risk_label="critical", risk_level=90,
        organization="Westfield University", sector="Education", attacker_group="Static Orchid", persona="aggressive",
        briefing="Student records were stolen.", suspected_exfiltration=True,
    )
    service = NegotiationService(store=get_store(), llm=StubLlm(), config=load_config(), model_name="stub-model")
    session = service.start(StartRequest(scenario=scenario, demand_usd=600_000, deadline_hours=36, defer_opening=True))
    assert session.scenario.organization == "Westfield University"
    assert session.initial_demand_usd == 600_000 and session.deadline_hours == 36
    from services.api.app.negotiation.prompts import attacker_system_prompt

    prompt = attacker_system_prompt(session)
    assert "Static Orchid" in prompt and "Westfield University" in prompt
