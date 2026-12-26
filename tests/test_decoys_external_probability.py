"""v2.7: decoy files, the second backup copy and the calibrated probability."""

import json
import os
import shutil
import time
from pathlib import Path

import pytest

from tests.test_live_protection import _login, live  # noqa: F401  (shared fixture)


@pytest.fixture
def ready(live, monkeypatch):  # noqa: F811
    from services.api.app import canary, external_backup as eb

    client, monitor, docs, tmp = live
    canary.CANARY.reset_cache()
    monkeypatch.setattr(canary, "MISSING_GRACE_SECONDS", 0.05)
    eb.EXTERNAL._synced, eb.EXTERNAL.last_error = None, None
    eb.EXTERNAL._stop.clear()  # set when the previous test closed the app
    yield client, monitor, docs, tmp, _login(client, "admin", "Admin@123"), _login(client, "analyst", "User@123")
    canary.CANARY.stop()
    canary.CANARY.reset_cache()


# --------------------------------------------------------------------------- decoys

def _place(client, admin):
    result = client.post("/api/live/decoys/place", headers=admin)
    assert result.status_code == 200, result.text
    return result.json()


def test_untouched_decoys_stay_quiet_and_look_clean(ready):
    from engine.scanner import scan_path
    from services.api.app.canary import CANARY

    client, monitor, docs, _tmp, admin, user = ready
    assert client.post("/api/live/decoys/place", headers=user).status_code == 403
    status = _place(client, admin)
    assert status["placed"] == status["counts"]["armed"] == 3
    paths = [Path(item["path"]) for item in status["items"]]
    assert all(path.parent == docs and scan_path(path).risk < 25 for path in paths)
    names = sorted([p.name for p in paths] + ["budget.xlsx", "Notes.txt", "a.txt"], key=str.lower)
    assert names[0].startswith("!") and names[-1].startswith("zz_"), "first and last in name order"
    paths[0].read_bytes()
    shutil.copy(paths[0], docs / "copy.txt")
    monitor.process_paths([(str(p), "created") for p in paths])
    assert CANARY.check() == [] and monitor.feed_since(0) == []
    client.post("/api/backups/snapshot", headers=admin)
    assert [f["name"] for f in client.get("/api/backups/files", headers=admin).json()["items"]] == ["copy.txt"], "decoys are not backed up"


@pytest.mark.parametrize("attack", ["encrypt", "edit", "rename", "delete"])
def test_touching_a_decoy_raises_a_critical_alert(ready, attack):
    from services.api.app.canary import CANARY

    client, _monitor, docs, _tmp, admin, user = ready
    target = Path(_place(client, admin)["items"][0]["path"])
    if attack == "encrypt":
        target.write_bytes(os.urandom(4000))
    elif attack == "edit":
        target.write_text(target.read_text() + "x")
    elif attack == "rename":
        target.rename(str(target) + ".locked")
    else:
        target.unlink()
    assert len(CANARY.check()) == 1
    assert CANARY.check() == [], "one alert per decoy"
    events = [e for e in client.get("/api/risk/events", headers=admin).json()["items"] if "decoy_file_touched" in e["contributing_signals"]]
    assert len(events) == 1 and events[0]["risk"] == 100
    entry = next(i for i in client.get("/api/live/feed", headers=user).json()["items"] if i["kind"] == "decoy")
    assert entry["risk"] == 100 and entry["probability"] is None and entry["risk_event_id"]
    status = client.get("/api/live/decoys", headers=user).json()
    assert status["counts"] == {"armed": 2, "tripped": 1}
    if attack in ("encrypt", "edit"):
        assert not target.exists() and entry["response"]["state"] == "quarantined"
    if attack == "rename":
        _monitor.process_paths([(str(target) + ".locked", "renamed")])
        assert "renamed to" in next(i for i in status["items"] if i["state"] == "tripped")["what"]
    assert client.get("/api/response/center/cases", headers=admin).json()["items"][0]["risk_score"] == 100
    assert "decoy" not in client.post("/api/backups/recover-all", headers=admin).text.lower()
    assert _place(client, admin)["counts"] == {"armed": 3, "tripped": 0}, "re-arm puts it back"
    assert CANARY.check() == []


def test_decoys_never_overwrite_or_delete_a_users_file(ready):
    from services.api.app.canary import CANARY

    client, _monitor, docs, tmp, admin, _user = ready
    mine = docs / "!_Account_Details.txt"
    mine.write_text("my own notes")
    status = _place(client, admin)
    assert status["placed"] == 2 and len(status["skipped"]) == 1
    changed = Path(status["items"][-1]["path"])
    changed.write_text("somebody typed here")
    left = client.post("/api/live/decoys/remove", headers=admin).json()
    assert left["items"] == [] and mine.read_text() == "my own notes" and [p.name for p in docs.iterdir()] == [mine.name]
    assert [p.read_text() for p in (tmp / "data" / "quarantine").iterdir()] == ["somebody typed here"], "changed decoy is kept, not deleted"
    assert CANARY.check() == []


def test_unplugged_folder_is_not_an_attack(ready):
    from services.api.app.canary import CANARY

    client, _monitor, docs, _tmp, admin, _user = ready
    _place(client, admin)
    docs.rename(docs.with_name("gone"))
    assert CANARY.check() == []


def test_live_watcher_trips_within_seconds_and_groups_one_attack(ready):
    from services.api.app.canary import CANARY

    client, monitor, docs, _tmp, admin, _user = ready
    _place(client, admin)
    monitor.start()
    CANARY.start()
    time.sleep(1.5)
    started = time.time()
    for path in sorted(docs.iterdir()):
        path.write_bytes(os.urandom(3000))
        path.rename(str(path) + ".locked")
    while time.time() - started < 8 and CANARY.status()["counts"]["tripped"] < 3:
        time.sleep(0.1)
    assert CANARY.status()["counts"]["tripped"] == 3
    assert time.time() - started < 4
    time.sleep(0.5)
    events = [e for e in client.get("/api/risk/events", headers=admin).json()["items"] if "decoy_file_touched" in e["contributing_signals"]]
    assert len(events) == 1


# --------------------------------------------------------------------------- external copy

def _backed_up(client, monitor, docs, name="thesis.txt", text="Chapter 1. Real work.\n"):
    path = docs / name
    path.write_text(text * 200)
    monitor.process_paths([(str(path), "created")])
    return path


def test_external_copy_survives_loss_of_the_local_backups(ready):
    from services.api.app.backup import BACKUP

    client, monitor, docs, tmp, admin, user = ready
    usb = tmp / "usb"
    usb.mkdir()
    (usb / "holiday.jpg").write_bytes(b"mine")
    path = _backed_up(client, monitor, docs)
    content = path.read_bytes()
    assert client.get("/api/backups/external", headers=user).status_code == 403
    chosen = client.put("/api/backups/external", json={"path": str(usb)}, headers=admin).json()
    assert chosen["connected"] and not chosen["up_to_date"]
    first = client.post("/api/backups/external/copy", headers=admin)
    assert first.json().get("copied") == 1, first.text
    assert client.post("/api/backups/external/copy", headers=admin).json()["copied"] == 0, "only new files are copied"
    assert client.get("/api/backups/external", headers=admin).json()["up_to_date"]
    assert client.post("/api/backups/external/check", headers=admin).json()["good"] == 1

    # Damaged local object: recovery uses the drive.
    sha = BACKUP.files()[0]["history"][0]["sha256"]
    BACKUP._object(sha).write_bytes(os.urandom(500))
    path.write_bytes(os.urandom(4000))
    result = client.post("/api/backups/restore", json={"path": str(path)}, headers=admin).json()
    assert result["status"] == "succeeded" and "external copy" in result["detail"] and path.read_bytes() == content

    # Whole local store gone (new PC): an empty list never wipes the drive, and the list can be loaded back.
    shutil.rmtree(tmp / "data" / "backups")
    BACKUP.reset_cache()
    assert client.post("/api/backups/external/copy", headers=admin).status_code == 200
    assert client.post("/api/backups/external/load", headers=admin).json() == {"files_added": 1, "copied": 1}
    path.unlink()
    assert client.post("/api/backups/restore", json={"path": str(path)}, headers=admin).json()["status"] == "succeeded"
    assert path.read_bytes() == content
    client.delete("/api/backups/external", headers=admin)
    assert (usb / "holiday.jpg").read_bytes() == b"mine" and (usb / "RDP-Backups" / "index.json").exists()


def test_wrong_or_missing_drive_is_never_written(ready):
    client, monitor, docs, tmp, admin, _user = ready
    usb = tmp / "usb"
    usb.mkdir()
    _backed_up(client, monitor, docs)
    client.put("/api/backups/external", json={"path": str(usb)}, headers=admin)
    usb.rename(tmp / "in_the_drawer")
    assert client.post("/api/backups/external/copy", headers=admin).status_code == 409
    usb.mkdir()  # another drive under the same letter
    assert client.get("/api/backups/external", headers=admin).json()["connected"] is False
    assert client.post("/api/backups/external/copy", headers=admin).status_code == 409 and list(usb.iterdir()) == []


def test_damaged_drive_files_are_found_and_replaced_and_a_damaged_list_is_kept(ready):
    client, monitor, docs, tmp, admin, _user = ready
    usb = tmp / "usb"
    usb.mkdir()
    _backed_up(client, monitor, docs)
    client.put("/api/backups/external", json={"path": str(usb)}, headers=admin)
    done = client.post("/api/backups/external/copy", headers=admin)
    assert done.status_code == 200, done.text
    stored = next((usb / "RDP-Backups" / "objects").glob("*/*"))
    stored.write_bytes(os.urandom(stored.stat().st_size))
    assert client.post("/api/backups/external/check", headers=admin).json()["damaged"] == 1
    first = client.post("/api/backups/external/copy", headers=admin)
    assert first.json().get("copied") == 1, first.text
    assert client.post("/api/backups/external/check", headers=admin).json()["good"] == 1
    index = usb / "RDP-Backups" / "index.json"
    index.write_bytes(os.urandom(300))
    before = index.read_bytes()
    answer = client.post("/api/backups/external/copy", headers=admin)
    assert answer.status_code == 409 and "damaged" in answer.json()["detail"] and index.read_bytes() == before


def test_unsuitable_places_are_refused(ready):
    client, _monitor, docs, tmp, admin, _user = ready
    for bad in ("relative", str(tmp / "missing"), str(docs), str(tmp / "data"), "/etc"):
        assert client.put("/api/backups/external", json={"path": bad}, headers=admin).status_code == 422, bad


# --------------------------------------------------------------------------- probability

def test_probability_rises_with_risk_and_never_claims_certainty():
    from engine.ml.calibration import probability_for

    values = [probability_for(risk) for risk in range(101)]
    assert values == sorted(values) and values[0] < 0.05 and values[100] > 0.9
    assert all(0 < value < 1 for value in values)


def test_isotonic_fit_and_errors():
    from engine.ml.calibration import brier, evaluate, expected_calibration_error, fit

    points = fit([(0, 0)] * 98 + [(50, 1)] * 10 + [(60, 0)] * 10 + [(90, 1)] * 98)
    assert points == [[0, 0.01], [50, 0.5], [60, 0.5], [90, 0.99]], "the falling part is pooled"
    assert brier([(1.0, 1), (0.0, 0)]) == 0 and expected_calibration_error([(0.5, 1), (0.5, 0)]) == 0
    assert evaluate(points, [(0, 0), (90, 1)])["files"] == 2


def test_bundled_table_matches_its_own_check():
    from engine.ml.calibration import BUNDLED

    table = json.loads(BUNDLED.read_text(encoding="utf-8"))
    assert not set(table["fit"]["seeds"]) & set(table["check"]["seeds"])
    assert table["check"]["ece_calibrated"] < 0.03 and table["check"]["brier_calibrated"] < table["check"]["brier_score_as_probability"]


def test_probability_is_shown_but_changes_no_decision(ready):
    client, monitor, docs, _tmp, admin, user = ready
    locked = docs / "a.xlsx.locked"
    locked.write_bytes(os.urandom(30000))
    monitor.process_paths([(str(locked), "created")])
    item = client.get("/api/live/feed", headers=user).json()["items"][0]
    threat = client.get("/api/protection/queue", headers=admin).json()["items"][0]
    assert item["risk"] == threat["risk"] == 100 and item["probability"] == threat["probability"] > 0.9
    check = client.get("/api/live/file-checks", headers=user).json()["items"][0]
    assert check["probability"] == item["probability"]
    upload = client.post("/api/scanner/file?filename=ok.txt", content=b"hello there\n" * 50, headers=user).json()
    assert upload["risk"] == 0 and upload["probability"] < 0.05
    assert client.get("/api/ml/calibration", headers=user).json()["available"]
