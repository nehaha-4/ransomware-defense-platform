"""Live protection: real-time folder monitoring, automatic response, admin queue and containment."""

import os
import subprocess
import sys
import time
from pathlib import Path

import psutil
import pytest


@pytest.fixture
def live(monkeypatch, tmp_path):
    watch = tmp_path / "watch"
    docs = tmp_path / "Documents"
    watch.mkdir()
    docs.mkdir()
    monkeypatch.setenv("RDP_STANDALONE", "1")
    monkeypatch.setenv("RDP_AUTH_REQUIRED", "1")
    monkeypatch.setenv("RDP_LIVE_MONITOR", "0")
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setenv("RDP_DATA_DIR", str(data_dir))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{data_dir / 'rdp.db'}")
    monkeypatch.setenv("RDP_FS_WATCH_PATH", str(watch))
    from fastapi.testclient import TestClient

    import services.api.app.live_monitor as lm
    import services.api.app.main as main
    from services.api.app import standalone as sa
    from services.api.app.protection import PROTECTION
    from services.api.app.settings import reset_settings_cache

    reset_settings_cache()
    PROTECTION.reset_cache()
    from services.api.app.backup import BACKUP

    BACKUP.reset_cache()
    lm.ACTIVITY.reset()
    worker = sa.FolderDetectionWorker(interval=3600)
    monkeypatch.setattr(sa, "WORKER", worker)
    monkeypatch.setattr(main, "WORKER", worker)
    monitor = lm.LiveMonitor()
    monitor.config = {"folders": [str(docs)], "enabled": True}
    monitor.watching = [str(docs)]
    monkeypatch.setattr(lm, "LIVE", monitor)
    import services.api.app.api_live as api_live

    monkeypatch.setattr(api_live, "LIVE", monitor)
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client, monitor, docs, tmp_path
    monitor.stop()
    worker.stop()
    PROTECTION.reset_cache()
    reset_settings_cache()


def _login(client, username, password):
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    return {"Authorization": f"Bearer {response.json()['token']}"}


def test_critical_file_is_quarantined_automatically_and_admin_can_release(live):
    client, monitor, docs, data = live
    admin = _login(client, "admin", "Admin@123")
    user = _login(client, "analyst", "User@123")
    secret = docs / "salaries.xlsx.locked"
    content = os.urandom(50_000)
    secret.write_bytes(content)
    clean = docs / "notes.txt"
    clean.write_text("Meeting at ten.\n" * 30)
    monitor.process_paths([(str(secret), "created"), (str(clean), "created")])

    feed = client.get("/api/live/feed", headers=user).json()["items"]
    flagged = next(item for item in feed if item["name"] == "salaries.xlsx.locked")
    assert flagged["risk"] >= 75 and flagged["risk_event_id"]
    assert flagged["response"]["state"] == "quarantined"
    assert any(item["name"] == "notes.txt" and item["risk"] < 25 for item in feed)
    assert not secret.exists(), "critical file is moved out of the user's folder"

    queue = client.get("/api/protection/queue", headers=admin).json()
    threat = next(item for item in queue["items"] if item["name"] == "salaries.xlsx.locked")
    assert threat["decision"]["by"] == "automatic" and threat["quarantine"]["sha256"]
    assert Path(threat["quarantine"]["vault_path"]).exists()

    assert client.post(f"/api/protection/threats/{threat['id']}/release", headers=user).status_code == 403
    released = client.post(f"/api/protection/threats/{threat['id']}/release", headers=admin).json()
    assert released["state"] == "released"
    assert secret.read_bytes() == content, "release restores the exact bytes"
    monitor.process_paths([(str(secret), "created")])
    assert secret.exists(), "a file the administrator released is not quarantined again"
    assert len([t for t in client.get("/api/protection/queue", headers=admin).json()["items"] if t["name"] == "salaries.xlsx.locked"]) == 1

    again = client.post(f"/api/protection/threats/{threat['id']}/quarantine", headers=admin).json()
    assert again["state"] == "quarantined" and not secret.exists()
    deleted = client.post(f"/api/protection/threats/{threat['id']}/delete", headers=admin).json()
    assert deleted["state"] == "deleted"
    assert not Path(threat["quarantine"]["vault_path"]).exists()
    assert [h["action"] for h in deleted["history"]][-3:] == ["release", "quarantine", "delete"]


def test_manual_mode_holds_for_review_and_medium_risk_is_monitored(live):
    client, monitor, docs, _data = live
    admin = _login(client, "admin", "Admin@123")
    assert client.put("/api/protection/mode", json={"mode": "manual"}, headers=_login(client, "analyst", "User@123")).status_code == 403
    assert client.put("/api/protection/mode", json={"mode": "manual"}, headers=admin).json()["mode"] == "manual"
    target = docs / "contract.docx.locked"
    target.write_bytes(os.urandom(30_000))
    monitor.process_paths([(str(target), "created")])
    threat = client.get("/api/protection/queue", headers=admin).json()["items"][0]
    assert threat["state"] == "held" and target.exists()
    assert "manual review" in " ".join(threat["decision"]["reasons"])


def test_realtime_watcher_sees_new_files(live):
    client, monitor, docs, _data = live
    monitor.start()
    time.sleep(1.0)
    (docs / "HOW_TO_DECRYPT_FILES.txt").write_text("Your files have been encrypted. Pay in bitcoin using the tor browser.")
    deadline = time.time() + 10
    items = []
    while time.time() < deadline:
        items = monitor.feed_since(0)
        if any(item["name"] == "HOW_TO_DECRYPT_FILES.txt" for item in items):
            break
        time.sleep(0.3)
    note = next(item for item in items if item["name"] == "HOW_TO_DECRYPT_FILES.txt")
    assert note["risk"] >= 50 and note["kind"] == "file"
    status = client.get("/api/live/status", headers=_login(client, "analyst", "User@123")).json()
    assert status["running"] and status["files_scanned"] >= 1
    assert status["folders"][0]["watching"] is True


def test_ransomware_preparation_command_raises_detection(live):
    client, monitor, _docs, _data = live
    hit = monitor.sampler.check_command(4242, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet", time.time())
    assert hit and hit["signal"] == "backup_destruction_command"
    events = client.get("/api/risk/events", headers=_login(client, "admin", "Admin@123")).json()["items"]
    assert any("backup_destruction_command" in event["contributing_signals"] for event in events)
    assert monitor.sampler.check_command(1, "notepad.exe", "notepad.exe report.txt", time.time()) is None


def test_folder_settings_validation(live):
    client, _monitor, docs, _data = live
    admin = _login(client, "admin", "Admin@123")
    bad = client.put("/api/live/folders", json={"folders": ["relative/path"]}, headers=admin)
    assert bad.status_code == 422
    ok = client.put("/api/live/folders", json={"folders": [str(docs)]}, headers=admin)
    assert ok.status_code == 200 and ok.json()["folders"][0]["path"] == str(docs.resolve())


def test_stop_suspicious_activity_quarantines_and_stops_writer(live, monkeypatch):
    client, monitor, docs, _data = live
    admin = _login(client, "admin", "Admin@123")
    client.put("/api/protection/mode", json={"mode": "manual"}, headers=admin)
    writer = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        proc = psutil.Process(writer.pid)
        monkeypatch.setattr(monitor.sampler, "attribute", lambda _path, _at=None, **_kw: {
            "pid": writer.pid, "name": proc.name(), "exe": None, "create_time": proc.create_time(),
            "method": "test attribution", "confidence": "medium"})
        files = []
        for index in range(3):
            target = docs / f"report_{index}.pdf.locked"
            target.write_bytes(os.urandom(40_000))
            files.append(target)
        monitor.process_paths([(str(path), "created") for path in files])
        assert all(path.exists() for path in files), "manual mode keeps files in place until the admin acts"
        case = next(item for item in client.get("/api/response/center/cases", headers=admin).json()["items"] if item["risk_score"] >= 80)
        result = client.post(f"/api/response/center/cases/{case['incident_id']}/contain", json={"confirm": True}, headers=admin)
        assert result.status_code == 200, result.text
        containment = result.json()["containment"]
        assert containment["status"] == "contained", containment
        steps = {step["action"]: step for step in containment["actions"]}
        assert steps["stop_process"]["status"] == "succeeded"
        assert steps["quarantine_files"]["status"] == "succeeded"
        assert not any(path.exists() for path in files)
        writer.wait(timeout=5)
    finally:
        if writer.poll() is None:
            writer.kill()


def test_protected_processes_are_never_stopped():
    from services.api.app.protection import stop_process

    assert stop_process({"pid": os.getpid(), "name": "python", "create_time": 0})["status"] == "refused"
    assert stop_process({"pid": 999999, "name": "gone.exe", "create_time": 0})["status"] == "not_needed"
    assert stop_process({"pid": 1234, "name": "explorer.exe", "create_time": 0})["status"] == "refused"


def test_packet_finding_becomes_live_network_detection(live):
    from types import SimpleNamespace

    client, monitor, _docs, _data = live
    finding = SimpleNamespace(
        id="f1", rule_id="tor_connection", risk_score=70, explanation="Connection to a known Tor relay port.",
        evidence="10.0.0.5 -> 185.220.101.1:9001", source_ip="10.0.0.5", destination_ip="185.220.101.1",
        destination_port=9001, protocol="TCP", observed_count=3, recommended_response="Block the destination and check the process.",
    )
    monitor._packet_alert(finding, 70)
    feed = client.get("/api/live/feed", headers=_login(client, "analyst", "User@123")).json()["items"]
    item = next(item for item in feed if item["kind"] == "network")
    assert item["risk"] == 70 and item["risk_event_id"]
    events = client.get("/api/risk/events", headers=_login(client, "admin", "Admin@123")).json()["items"]
    assert any("packet_tor_connection" in event["contributing_signals"] for event in events)



def test_backup_and_one_click_recovery_after_encryption(live):
    client, monitor, docs, _data = live
    admin = _login(client, "admin", "Admin@123")
    original = docs / "thesis.docx.txt"
    content = ("Chapter 1. Introduction to ransomware defence.\n" * 400).encode()
    original.write_bytes(content)
    monitor.process_paths([(str(original), "created")])  # clean file: backed up live
    status = client.get("/api/backups/status", headers=admin).json()
    assert status["files_protected"] == 1

    encrypted = docs / "thesis.docx.txt.locked"  # the attack: encrypted copy, original removed
    encrypted.write_bytes(os.urandom(len(content)))
    original.unlink()
    monitor.process_paths([(str(encrypted), "created")])
    queue = client.get("/api/protection/queue", headers=admin).json()["items"]
    threat = next(item for item in queue if item["name"] == "thesis.docx.txt.locked")
    assert threat["state"] == "quarantined" and threat["backup"]["available"]

    result = client.post("/api/backups/recover-all", headers=admin).json()
    assert result["restored"] == 1, result
    assert original.read_bytes() == content, "the exact original is back"
    assert client.post("/api/backups/recover-all", headers=_login(client, "analyst", "User@123")).status_code == 403


def test_snapshot_skips_encrypted_files(live):
    client, _monitor, docs, _data = live
    admin = _login(client, "admin", "Admin@123")
    (docs / "notes.txt").write_text("Plain notes.\n" * 50)
    (docs / "budget.xlsx.locked").write_bytes(os.urandom(20000))
    snap = client.post("/api/backups/snapshot", headers=admin).json()
    assert snap["file_count"] >= 1 and snap["skipped_risky"] >= 1
    names = [f["name"] for f in client.get("/api/backups/files", headers=admin).json()["items"]]
    assert "notes.txt" in names and "budget.xlsx.locked" not in names


def test_notification_settings_hide_secrets_and_send(live, monkeypatch):
    client, _monitor, _docs, _data = live
    admin = _login(client, "admin", "Admin@123")
    assert client.get("/api/notify/settings", headers=_login(client, "analyst", "User@123")).status_code == 403
    saved = client.put("/api/notify/settings", json={"telegram": {"enabled": True, "bot_token": "123:secret", "chat_id": "42"}}, headers=admin).json()
    assert saved["telegram"]["bot_token"] == "" and saved["telegram"]["bot_token_set"] is True
    sent = []
    from services.api.app.notify import NOTIFIER

    monkeypatch.setattr(NOTIFIER, "_send_telegram", lambda cfg, text: sent.append((cfg["bot_token"], text)))
    assert client.post("/api/notify/test/telegram", headers=admin).json()["status"] == "sent"
    assert sent and sent[0][0] == "123:secret"
    assert NOTIFIER.threat(risk=95, title="Suspected ransomware", details=["Files: a.locked"], action="quarantined") is True
    NOTIFIER._flush()
    assert "risk 95" in sent[-1][1] and "quarantined" in sent[-1][1]
    assert NOTIFIER.threat(risk=40, title="minor", details=[], action="logged") is False


def test_pdf_reports_and_ml_model(live):
    client, monitor, docs, _data = live
    admin = _login(client, "admin", "Admin@123")
    for index in range(2):
        (docs / f"report_{index}.pdf.locked").write_bytes(os.urandom(30000))
    monitor.process_paths([(str(docs / f"report_{index}.pdf.locked"), "created") for index in range(2)])
    case = client.get("/api/response/center/cases", headers=admin).json()["items"][0]
    pdf = client.get(f"/api/reports/incident/{case['incident_id']}.pdf", headers=admin)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-1.4") and pdf.content.rstrip().endswith(b"%%EOF")
    summary = client.get("/api/reports/summary.pdf", headers=_login(client, "analyst", "User@123"))
    assert summary.status_code == 200 and summary.content.startswith(b"%PDF")
    model = client.get("/api/ml/model", headers=admin).json()
    assert model["available"] and model["meta"]["ml"]["accuracy"] > 0.9
    feed = client.get("/api/live/feed", headers=admin).json()["items"]
    assert all(item["ml"] and "probability" in item["ml"] for item in feed if item["kind"] == "file")


def test_baseline_scan_records_history_and_catches_old_threats(live):
    client, monitor, docs, _data = live
    for index in range(5):
        (docs / f"doc_{index}.txt").write_text(f"Document {index}\n" * 100)
    (docs / "HOW_TO_DECRYPT.txt").write_text("Your files have been encrypted. Pay bitcoin via tor browser.")
    result = monitor.baseline_scan()
    assert result["files"] >= 6 and result["flagged"] == 1
    entropy = client.get("/api/file-entropy", headers=_login(client, "analyst", "User@123")).json()
    assert len(entropy["items"]) >= 6
    assert monitor.baseline_scan()["flagged"] == 0, "a threat already in the queue is not reported twice"
    activity = client.get("/api/live/activity", headers=_login(client, "analyst", "User@123")).json()
    assert activity["hours"][-1]["files"] >= 11 and len(activity["days"]) == 7
