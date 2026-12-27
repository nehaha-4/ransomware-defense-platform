"""v2.8.3: healthy PDFs, the platform's own code, and advice about a program that was only a guess."""

import base64
import os
import subprocess
import time
import zlib
from pathlib import Path

import pytest

from engine.scanner import scan_bytes, scan_path
from engine.structure import check_bytes

ROOT = Path(__file__).resolve().parents[1]


def pdf(encode, filters: bytes, parts: int = 12) -> bytes:
    out = b"%%%s-1.4\n" % b"PDF"  # written apart, or this file itself would look like a damaged PDF
    for n in range(parts):
        text = "".join(f"BT ({n} {i} {i * 7919 % 1000} lecture notes) Tj ET\n" for i in range(200)).encode()
        body = encode(text)
        out += b"%d 0 obj\n<< /Filter %s /Length %d >>\nstream\n" % (n + 1, filters, len(body)) + body + b"\nendstream\nendobj\n"
    return out + b"xref\n0 1\ntrailer\n<< /Size 1 >>\nstartxref\n%d\n%%%%EOF\n" % len(out)


def flate85(text: bytes) -> bytes:
    return base64.a85encode(zlib.compress(text), wrapcol=76) + b"~>"


KINDS = {
    "flate": (zlib.compress, b"/FlateDecode"),
    "reportlab": (flate85, b"[ /ASCII85Decode /FlateDecode ]"),
    "no checksum": (lambda t: zlib.compress(t)[:-4], b"/FlateDecode"),
    "wrong checksum": (lambda t: zlib.compress(t)[:-4] + b"\0\0\0\0", b"/FlateDecode"),
}


@pytest.mark.parametrize("kind", KINDS)
def test_healthy_pdf_is_not_a_threat(kind):
    data = pdf(*KINDS[kind])
    assert check_bytes(data).state == "ok"
    assert scan_bytes("notes.pdf", data).risk < 25


@pytest.mark.parametrize("kind", KINDS)
def test_scrambled_pdf_is_still_found(kind):
    data = bytearray(pdf(*KINDS[kind]))
    for start in range(600, len(data) - 1200, 1024):  # every second 512 bytes, like partial encryption
        data[start:start + 512] = os.urandom(512)
    assert scan_bytes("notes.pdf", bytes(data)).risk >= 50


def test_own_program_files_raise_no_alarm():
    names = subprocess.check_output(["git", "ls-files", "*.py", "*.ts", "*.tsx", "*.js"], cwd=ROOT, text=True).splitlines()
    assert names
    assert [name for name in names if (ROOT / name).is_file() and scan_path(ROOT / name).risk >= 25] == []


def test_real_note_and_scrambled_code_are_still_found():
    note = b"Your files have been encrypted. To get them back you must pay 2 bitcoin. Use the Tor Browser. Contact us."
    assert scan_bytes("message.txt", note).risk >= 40
    assert scan_bytes("message.html", note).risk >= 40
    assert scan_bytes("app.py", os.urandom(20000)).risk >= 50


def test_platform_cannot_quarantine_its_own_code(monkeypatch):
    from services.api.app.live_monitor import LIVE
    from services.api.app.protection import PROTECTION

    monkeypatch.setitem(LIVE.config, "folders", [str(ROOT)])
    assert "belongs to" in PROTECTION._allowed(ROOT / "engine" / "scanner.py")
    assert "belongs to" in PROTECTION._allowed(ROOT / "run.py")
    assert PROTECTION._allowed(ROOT / "risk-test-files" / "a.docx.locked") is None
    assert PROTECTION._allowed(ROOT / "engine" / "scanner.py.locked") is None


def test_guess_is_never_an_instruction_to_stop():
    from services.api.app.api_audit import _actions
    from services.api.app.live_monitor import writer_advice

    guess = {"name": "OneDrive.Sync.Service.exe", "pid": 6436, "confidence": "medium", "method": "busiest disk writer; this is a guess"}
    assert not writer_advice(guess).startswith("Stop")
    assert writer_advice({"name": "bad.exe", "pid": 5, "confidence": "high", "method": "open file handle"}).startswith("Stop bad.exe (PID 5)")
    old = ["Stop OneDrive.Sync.Service.exe (PID 6436): busiest disk writer at that moment (1 KB); this is a guess as the writer", "Review files"]
    assert _actions({"recommended_actions": old})[0] == "Review files"
    assert not any(step.startswith("Stop") for step in _actions({"recommended_actions": old}))


@pytest.mark.parametrize("confidence, level", [("medium", "medium"), ("strong", "high")])
def test_host_monitoring_does_not_accuse_a_guessed_program(monkeypatch, confidence, level):
    from services.api.app import api_live

    proc = {"pid": os.getpid(), "name": "firefox.exe", "confidence": confidence, "method": "writing pattern"}
    monkeypatch.setattr(api_live.LIVE, "feed", [{"name": "a.docx.locked", "risk": 100, "at": time.time(), "process": proc}])
    row = next(item for item in api_live._ProcessTable()._build()["items"] if item["pid"] == os.getpid())
    assert row["level"] == level


@pytest.mark.parametrize("elevated, was_elevated, restarted", [(True, False, True), (True, True, False), (False, False, False)])
def test_run_as_administrator_replaces_a_normal_background_copy(monkeypatch, elevated, was_elevated, restarted):
    import run
    from engine.monitoring.net import packet_capture
    from services.api.app import background

    calls = []
    monkeypatch.setattr(packet_capture, "is_elevated", lambda: elevated)
    monkeypatch.setattr(run, "running", lambda _port: {"service": "api", "background": True, "administrator": was_elevated})
    monkeypatch.setattr(run, "stop", lambda _port: calls.append("stop") or 0)
    monkeypatch.setattr(run.time, "sleep", lambda _s: None)
    monkeypatch.setattr(background, "launch", lambda _port: calls.append("launch"))
    assert run.start_background(8000, browser=False) == 0
    assert calls == (["stop", "launch"] if restarted else [])


def test_capture_suggests_the_network_in_use(monkeypatch):
    scapy_all = pytest.importorskip("scapy.all")
    from types import SimpleNamespace as Iface

    from engine.monitoring.net import packet_capture

    cards = {"lo": Iface(network_name="npf_lo", description="Software Loopback Interface 1", ips={4: ["127.0.0.1"]}),
             "wifi": Iface(network_name="npf_wifi", description="Wi-Fi card", ips={4: ["192.168.1.7"]})}
    monkeypatch.setattr(scapy_all, "conf", Iface(ifaces=cards, route=None))
    monkeypatch.setattr(packet_capture, "_internet_address", lambda: "192.168.1.7")
    labels, default = packet_capture._scapy_interface_details()
    assert default == "npf_wifi" and "npf_lo" in labels
