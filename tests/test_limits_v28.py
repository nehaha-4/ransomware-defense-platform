"""v2.8: partly scrambled files, fast reaction, freezing the attacking program, running without a window."""

import io
import os
import random
import subprocess
import sys
import time
import zipfile
import zlib
from pathlib import Path

import psutil
import pytest

from engine.scanner import scan_bytes
from engine.structure import check_bytes, scrambled_since

from .test_live_protection import _login, live  # noqa: F401


def _docx(seed: int = 1, size: int = 60_000) -> bytes:
    rng = random.Random(seed)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<w:document>" + " ".join(str(rng.random()) for _ in range(size // 18)) + "</w:document>")
        archive.writestr("word/media/photo.bin", rng.randbytes(size))
    return buffer.getvalue()


def _png() -> bytes:
    rng = random.Random(3)
    raw = b"".join(b"\0" + rng.randbytes(300) for _ in range(200))

    def chunk(kind: bytes, body: bytes) -> bytes:
        return len(body).to_bytes(4, "big") + kind + body + zlib.crc32(kind + body).to_bytes(4, "big")

    head = (100).to_bytes(4, "big") + (200).to_bytes(4, "big") + bytes([8, 2, 0, 0, 0])
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", head) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def _scramble(data: bytes, every: int = 4, block: int = 4096) -> bytes:
    """What intermittent encryption leaves behind: the start is untouched, some later blocks are random."""
    out = bytearray(data)
    for start in range(block, len(out) - block, block * every):
        out[start:start + block] = os.urandom(block)
    return bytes(out)


def _ids(result) -> set[str]:
    return {indicator.id for indicator in result.indicators}


# --------------------------------------------------------------------------- partly scrambled files
@pytest.mark.parametrize("name, make", [("report.docx", _docx), ("photo.png", _png)])
def test_partly_scrambled_file_is_held_and_its_healthy_original_is_not(name, make):
    healthy = make()
    assert scan_bytes(name, healthy).risk < 25
    result = scan_bytes(name, _scramble(healthy))
    assert "partly_scrambled" in _ids(result) and result.risk >= 50


def test_partly_scrambled_text_is_found():
    text = b"The quick brown fox jumps over the lazy dog.\r\n" * 2000
    assert scan_bytes("notes.txt", text).risk < 25
    assert scan_bytes("notes.txt", _scramble(text)).risk >= 50


def test_cut_off_download_is_not_called_an_attack():
    result = scan_bytes("report.docx", _docx()[:40_000])
    assert result.risk < 25 and "partly_scrambled" not in _ids(result)


def test_unknown_ending_on_a_scrambled_file_is_critical():
    result = scan_bytes("invoice.pdf.x7k2q", os.urandom(50_000))
    assert {"appended_extension", "header_scrambled"} <= _ids(result) and result.risk >= 75


def test_harmless_look_alikes_stay_low():
    update = b"\xcc\x2a\x38\xa2PA30" + os.urandom(9000)  # how Windows stores its own updates
    assert scan_bytes("dpapi.dll", update).risk < 25
    awareness = "Ransomware asks for bitcoin and sends people to a page in the Tor Browser. Keep backups. Never pay. " * 5
    assert scan_bytes("security_tips.txt", awareness.encode()).risk < 50


def test_backup_reveals_scrambling_where_the_format_cannot(tmp_path, live):  # noqa: F811
    from services.api.app.backup import BACKUP

    _client, monitor, docs, _data = live
    video = docs / "holiday.mp4"
    content = b"\0\0\0\x18ftypmp42" + random.Random(5).randbytes(200_000)
    video.write_bytes(content)
    BACKUP.backup_file(video, risk=0)
    scrambled = _scramble(content)
    assert check_bytes(scrambled).state != "broken", "a video has no checksum to give it away"
    video.write_bytes(scrambled)
    item = monitor.process_paths([(str(video), "modified")])[0]
    assert "overwritten_blocks" in {i["id"] for i in item["indicators"]} and item["risk"] >= 50


def test_longer_or_readable_edits_are_not_scrambling(tmp_path):
    before, after = tmp_path / "a", tmp_path / "b"
    before.write_bytes(b"line of text\n" * 5000)
    after.write_bytes(b"line of TEXT\n" * 5000)
    assert scrambled_since(before, after)[0] == 0
    after.write_bytes(before.read_bytes() + os.urandom(8192))
    assert scrambled_since(before, after)[0] == 0


# --------------------------------------------------------------------------- reaction and the program behind it
def _writer(process: subprocess.Popen, confidence: str) -> dict:
    handle = psutil.Process(process.pid)
    return {"pid": process.pid, "name": "attacker-test.exe", "exe": sys.executable, "create_time": handle.create_time(),
            "cmdline": "", "written_bytes": 1, "method": "its writing pattern", "confidence": confidence}


@pytest.fixture
def bystander(monkeypatch):
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    # This test is the parent of the process, and the platform never touches its own children.
    import services.api.app.protection as protection

    monkeypatch.setattr(protection, "is_protected_process", lambda pid, name: None)
    yield process
    try:
        psutil.Process(process.pid).resume()
    except psutil.Error:
        pass
    process.kill()
    process.wait()


def _damage(docs: Path, count: int) -> list[tuple[str, str]]:
    paths = [docs / f"file{i}.docx.x7k2q" for i in range(count)]
    for path in paths:
        path.write_bytes(os.urandom(20_000))
    return [(str(path), "renamed") for path in paths]


def test_strongly_suspected_program_is_paused_and_can_be_resumed(live, bystander, monkeypatch):  # noqa: F811
    client, monitor, docs, _data = live
    admin, user = _login(client, "admin", "Admin@123"), _login(client, "analyst", "User@123")
    monkeypatch.setattr(monitor, "identify_writer", lambda _paths: _writer(bystander, "strong"))
    monitor.process_paths(_damage(docs, 4))
    process = psutil.Process(bystander.pid)
    assert process.status() == psutil.STATUS_STOPPED
    items = client.get("/api/protection/paused", headers=admin).json()["items"]
    assert [item["pid"] for item in items] == [bystander.pid]

    url = f"/api/protection/paused/{bystander.pid}/resume"
    assert client.post(url, headers=user).status_code == 403
    import services.api.app.live_monitor as lm

    assert lm.LIVE is monitor
    assert client.post(url, headers=admin).json()["items"] == []
    assert process.status() != psutil.STATUS_STOPPED
    monitor.process_paths(_damage(docs, 5))
    assert process.status() != psutil.STATUS_STOPPED, "a program the administrator trusts is not paused again"


def test_a_guess_never_touches_the_program(live, bystander, monkeypatch):  # noqa: F811
    client, monitor, docs, _data = live
    monkeypatch.setattr(monitor, "identify_writer", lambda _paths: _writer(bystander, "medium"))
    monitor.process_paths(_damage(docs, 6))
    assert bystander.poll() is None and psutil.Process(bystander.pid).status() != psutil.STATUS_STOPPED
    assert client.get("/api/protection/paused", headers=_login(client, "admin", "Admin@123")).json()["items"] == []


def test_a_program_that_writes_a_little_is_not_blamed(tmp_path):
    import services.api.app.live_monitor as lm

    files = [tmp_path / f"f{i}.docx" for i in range(5)]
    for path in files:
        path.write_bytes(os.urandom(200_000))
    now, touched = time.time(), [str(path) for path in files]

    def ask(amount: int) -> str:
        sampler = lm.ProcessSampler()
        sampler.recent.append({"at": now, "pid": 4_000_001, "name": "logger.exe", "exe": None, "create_time": 1.0, "bytes": amount})
        return sampler.attribute(touched[0], now, touched=touched)["confidence"]

    assert ask(600) == "medium", "the only writer we can see is not automatically the attacker"
    assert ask(1_000_000) == "strong"


def _ask(files: list[Path], *writers: tuple[str, str | None, int]) -> dict:
    import services.api.app.live_monitor as lm

    sampler = lm.ProcessSampler()
    now = time.time()
    for number, (name, exe, amount) in enumerate(writers):
        sampler.recent.append({"at": now, "pid": 4_000_001 + number, "name": name, "exe": exe, "create_time": 1.0, "bytes": amount})
    return sampler.attribute(str(files[0]), now, touched=[str(path) for path in files])


def test_a_browser_is_not_blamed_for_files_that_explorer_unpacked(tmp_path):
    files = [tmp_path / f"f{i}.docx.locked" for i in range(8)]
    for path in files:
        path.write_bytes(os.urandom(200_000))
    firefox = "C:\\Program Files\\Mozilla Firefox\\firefox.exe"
    # what happened on a real PC: a busy browser while Explorer unpacked a zip
    assert _ask(files, ("firefox.exe", firefox, 21_000_000), ("explorer.exe", "C:\\Windows\\explorer.exe", 1_700_000))["confidence"] == "medium"
    assert _ask(files, ("tool.exe", "C:\\Users\\me\\tool.exe", 4_000_000), ("explorer.exe", None, 1_700_000))["confidence"] == "medium"
    assert _ask(files, ("firefox.exe", firefox, 1_700_000))["confidence"] == "medium", "an installed program needs more than a pattern"
    assert _ask(files, ("tool.exe", "C:\\Users\\me\\tool.exe", 40_000_000))["confidence"] == "medium", "busy with something else"
    assert _ask(files, ("tool.exe", "C:\\Users\\me\\tool.exe", 1_700_000), ("explorer.exe", None, 4_000))["confidence"] == "strong"


def test_windows_process_list_is_read_correctly():
    import ctypes
    import struct

    from services.api.app.process_io import parse_windows

    buffer = ctypes.create_string_buffer(2000)
    address = ctypes.addressof(buffer)
    created = int((1_798_300_000.5 + 11644473600) * 1e7)

    def record(at: int, following: int, pid: int, name: str, written: int, text_at: int) -> None:
        raw = name.encode("utf-16-le")
        struct.pack_into("<I", buffer, at, following)
        struct.pack_into("<q", buffer, at + 32, created)
        struct.pack_into("<HH4xQ", buffer, at + 56, len(raw), len(raw) + 2, address + text_at)
        struct.pack_into("<Q", buffer, at + 80, pid)
        struct.pack_into("<q", buffer, at + 240, written)
        buffer[text_at:text_at + len(raw)] = raw

    record(0, 600, 4321, "explorer.exe", 123_456, 400)
    record(600, 0, 99, "tööl.exe", 7, 1100)
    rows = parse_windows(memoryview(buffer).cast("B"), address, 2000)
    assert [(row.pid, row.name, row.written) for row in rows] == [(4321, "explorer.exe", 123_456), (99, "tööl.exe", 7)]
    assert abs(rows[0].created - 1_798_300_000.5) < 0.01


def test_a_rush_of_files_is_checked_without_waiting_for_a_quiet_moment(live):  # noqa: F811
    _client, monitor, docs, _data = live
    now = time.time()
    for i in range(30):
        monitor._changes.append((now, f"{docs}/f{i}"))
        monitor._pending[f"{docs}/f{i}"] = (now - 0.3, now - 0.2, "renamed" if i == 29 else "modified")
    due = monitor._due()
    assert 0 < len(due) < 30 and due[0][0].endswith("f29"), "a first batch at once, renamed files before the others"
    monitor._pending.clear()
    monitor._pending["busy"] = (now - 5, now, "modified")
    assert monitor._due() == [("busy", "modified", True)], "a file that never stops changing is still looked at"


# --------------------------------------------------------------------------- running without a window
def test_always_on_is_for_administrators_and_reports_its_state(live):  # noqa: F811
    client, _monitor, _docs, _data = live
    admin, user = _login(client, "admin", "Admin@123"), _login(client, "analyst", "User@123")
    state = client.get("/api/protection/always-on", headers=admin).json()
    assert set(state) == {"background", "windows", "autostart", "controlled_folder_access"}
    assert client.put("/api/protection/always-on", json={"autostart": True}, headers=user).status_code == 403
    health = client.get("/health").json()
    assert health["version"] == "2.8.3" and health["background"] is False


@pytest.mark.skipif(os.name == "nt", reason="uses its own port and process signals")
def test_background_run_comes_back_after_a_crash_and_stops_on_request(tmp_path):
    root, port = Path(__file__).resolve().parents[1], "8461"
    env = dict(os.environ, RDP_DATA_DIR=str(tmp_path / "data"), RDP_LIVE_MONITOR="0", RDP_FS_WATCH_PATH=str(tmp_path / "data" / "watch"),
               DATABASE_URL=f"sqlite:///{tmp_path / 'rdp.db'}")

    def run(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "run.py", "--port", port, *args], cwd=root, env=env, capture_output=True, text=True, timeout=120)

    def servers() -> list[psutil.Process]:
        return [p for p in psutil.process_iter(["cmdline"]) if {"--no-browser", port} <= set(p.info["cmdline"] or []) and "--background" not in p.info["cmdline"]]

    try:
        started = run("--background", "--no-browser")
        assert started.returncode == 0, started.stdout + started.stderr
        assert "already running" in run("--background", "--no-browser").stdout
        first = servers()[0]
        first.kill()
        deadline = time.time() + 40
        while time.time() < deadline and not [p for p in servers() if p.pid != first.pid]:
            time.sleep(0.3)
        assert [p for p in servers() if p.pid != first.pid], "the supervisor brings the platform back"
        time.sleep(4)
    finally:
        stopped = run("--stop")
    assert "OFF" in stopped.stdout
    assert not [p for p in psutil.process_iter(["cmdline"]) if {"--supervise", port} <= set(p.info["cmdline"] or []) and p.status() != "zombie"], "stop returns when all is closed"
    assert not servers()
