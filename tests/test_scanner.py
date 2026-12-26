import os
import time

from engine.scanner import scan_bytes, scan_folder


def test_plain_text_is_clean():
    result = scan_bytes("notes.txt", b"meeting notes for the project review\n" * 200)
    assert result.risk < 25
    assert result.severity == "low"


def test_random_bytes_with_document_extension_are_flagged():
    result = scan_bytes("report.docx", os.urandom(64 * 1024))
    ids = {item.id for item in result.indicators}
    assert "high_entropy" in ids
    assert "header_scrambled" in ids
    assert result.risk >= 50


def test_ransom_extension_and_entropy_is_critical():
    result = scan_bytes("budget.xlsx.locked", os.urandom(64 * 1024))
    assert result.severity == "critical"


def test_real_zip_signature_is_not_flagged_for_entropy():
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:  # stored photos: near-random content, valid ZIP structure
        archive.writestr("IMG_0001.jpg", b"\xff\xd8\xff\xe0" + os.urandom(64 * 1024) + b"\xff\xd9")
    result = scan_bytes("photos.zip", buf.getvalue())
    assert result.risk < 25
    assert result.ml is not None and result.ml["label"] == "normal"


def test_intermittent_encryption_is_caught_by_structure_and_model():
    import io
    import zipfile

    import random

    words = "quarterly report budget review meeting revenue customer invoice student marks".split()
    rng = random.Random(4)
    text = " ".join(rng.choice(words) + str(rng.randint(0, 999)) for _ in range(30000))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("word/document.xml", f"<w:p>{text}</w:p>")
    doc = bytearray(buf.getvalue())
    assert len(doc) > 30000
    assert scan_bytes("budget.docx", bytes(doc)).risk < 25, "the intact document is normal"
    for start in range(4096, len(doc), 8192):  # encrypt every other 4 KB block, keep the ZIP header
        doc[start:start + 4096] = os.urandom(len(doc[start:start + 4096]))
    doc[-2048:] = os.urandom(2048)
    result = scan_bytes("budget.docx", bytes(doc))
    assert result.ml["label"] == "ransomware"
    assert any(ind.id == "partly_scrambled" for ind in result.indicators)


def test_ransom_note_is_detected():
    note = b"Your files have been encrypted! Send 0.5 bitcoin to our wallet. Use Tor Browser to reach our .onion site."
    result = scan_bytes("HOW_TO_DECRYPT.txt", note)
    assert result.risk >= 75


def test_desktop_extension_is_not_a_ransom_extension():
    result = scan_bytes("app.desktop", b"[Desktop Entry]\nName=App\n")
    assert result.risk == 0


def test_folder_burst_detection(tmp_path):
    for index in range(6):
        (tmp_path / f"doc_{index}.docx.wannacry-demo").write_bytes(os.urandom(32 * 1024))
    (tmp_path / "readme.txt").write_text("hello world\n" * 50)
    report = scan_folder(tmp_path, now=time.time())
    assert report["summary"]["burst_detected"] is True
    assert report["summary"]["flagged_count"] == 6
    clean = [f for f in report["files"] if f["name"] == "readme.txt"][0]
    assert clean["risk"] == 0


def test_scan_endpoints(offline_api, tmp_path, monkeypatch):
    monkeypatch.setenv("RDP_FS_WATCH_PATH", str(tmp_path))
    from services.api.app.settings import reset_settings_cache

    reset_settings_cache()
    (tmp_path / "invoice.pdf.locked").write_bytes(os.urandom(16 * 1024))
    response = offline_api.post("/api/scanner/file?filename=x.docx", content=os.urandom(8192),
                                headers={"Content-Type": "application/octet-stream"})
    assert response.status_code == 200
    assert response.json()["risk"] >= 50
    watch = offline_api.get("/api/scanner/watch").json()
    assert watch["available"] is True
    assert watch["files"][0]["severity"] == "critical"
    assert offline_api.get("/api/scanner/history").json()["items"]


def test_simulation_creates_and_cleans_only_its_folder(offline_api, tmp_path, monkeypatch):
    monkeypatch.setenv("RDP_FS_WATCH_PATH", str(tmp_path))
    from services.api.app.settings import reset_settings_cache

    reset_settings_cache()
    keep = tmp_path / "my_file.txt"
    keep.write_text("keep me")
    created = offline_api.post("/api/scanner/simulate?files=6").json()
    assert len(created["files_created"]) == 7
    report = offline_api.get("/api/scanner/watch").json()
    assert report["summary"]["burst_detected"] is True
    assert report["summary"]["flagged_count"] >= 7
    removed = offline_api.delete("/api/scanner/simulate").json()["removed"]
    assert len(removed) == 1
    assert keep.exists()
    assert [p.name for p in tmp_path.iterdir()] == ["my_file.txt"]
