"""Quick file scanner: on-demand ransomware indicators for one file or a folder.

This is a lightweight, explainable companion to the full streaming pipeline
(watcher -> Redis -> features -> detection). It needs no PostgreSQL, Redis or
background worker, so it can demonstrate detection live: drop a file into the
dashboard, or into the watch folder, and see why it is (or is not) flagged.

Indicators (each one is reported with its evidence and points):

* high Shannon entropy (>= 7.5 bits/byte) in a file type that is normally not
  compressed, which is typical of encrypted content;
* a ransomware-style extension (``.locked``, ``.encrypted``, ``.wncry``, ...);
* file content that does not match its extension's magic bytes;
* a ransom-note file name or ransom-note wording;
* (folder only) a burst of many high-entropy files changed within two minutes.

The score is an evidence index from 0 to 100, not a probability (engine/ml/
calibration.py estimates one and shows it next to the score). Nothing is
modified, moved or deleted.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from engine.monitoring.fs.entropy import measure_file_entropy, shannon_entropy

HIGH_ENTROPY = 7.5
BURST_WINDOW_SECONDS = 120
BURST_MIN_FILES = 5
MAX_FOLDER_FILES = 500
HEADER_BYTES = 4096
# Files up to 1 MB are measured exactly; larger ones from 3 samples of 128 KB (start, middle, end), which is
# just as reliable for spotting encryption and keeps scanning fast on folders full of photos and videos.
SCAN_EXACT_MAX_BYTES = 1024 * 1024
SCAN_SEGMENT_BYTES = 128 * 1024

RANSOM_EXTENSION_MARKERS = (
    "locked", "encrypt", "crypt", "wncry", "wcry", "wnry", "wannacry", "lockbit", "ryuk", "ryk",
    "conti", "akira", "locky", "cerber", "zepto", "ransom", "pay2key", "djvu", "stop", "enc",
)
RANSOM_NOTE_NAMES = re.compile(
    r"(how[_ -]?to[_ -]?(decrypt|restore|recover)|readme[_ -]?(decrypt|for[_ -]?decrypt|restore)|"
    r"decrypt[_ -]?(instructions|files|me)|restore[_ -]?(my[_ -]?)?files|_readme|!+[_ -]*read[_ -]?me|read[_ -]?me[_ -]?(now|first|important)?[_ -]*!+|recovery[_ -]?instructions|files?[_ -]?(are[_ -]?)?encrypted|(get|recover)[_ -]?(your|my)?[_ -]?files[_ -]?back|ransom[_ -]?note|unlock[_ -]?files)",
    re.IGNORECASE,
)
RANSOM_NOTE_WORDS = ("bitcoin", "btc wallet", "monero", "decrypt your files", "your files have been encrypted",
                     "private key", "tor browser", ".onion", "pay the ransom", "decryption tool")

# Extensions whose content is legitimately compressed or encrypted-looking.
COMPRESSED_EXTENSIONS = {
    ".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".tgz", ".jpg", ".jpeg", ".png", ".gif", ".webp",
    ".mp3", ".mp4", ".m4a", ".mkv", ".avi", ".mov", ".docx", ".xlsx", ".pptx", ".odt", ".ods",
    ".pdf", ".jar", ".apk", ".exe", ".dll", ".msi", ".iso", ".woff", ".woff2", ".pyc",
}
TEXT_EXTENSIONS = {".txt", ".csv", ".md", ".json", ".xml", ".html", ".htm", ".log", ".py", ".js", ".ts",
                   ".css", ".ini", ".yaml", ".yml", ".sql", ".java", ".c", ".cpp", ".rtf"}
MAGIC = {
    ".pdf": [b"%PDF"],
    ".png": [b"\x89PNG"],
    ".jpg": [b"\xff\xd8\xff"], ".jpeg": [b"\xff\xd8\xff"],
    ".gif": [b"GIF8"],
    ".zip": [b"PK\x03\x04", b"PK\x05\x06"], ".docx": [b"PK\x03\x04"], ".xlsx": [b"PK\x03\x04"],
    ".pptx": [b"PK\x03\x04"], ".odt": [b"PK\x03\x04"], ".jar": [b"PK\x03\x04"],
    ".exe": [b"MZ"], ".dll": [b"MZ"],
    ".7z": [b"7z\xbc\xaf\x27\x1c"], ".gz": [b"\x1f\x8b"], ".rar": [b"Rar!"],
    ".doc": [b"\xd0\xcf\x11\xe0"], ".xls": [b"\xd0\xcf\x11\xe0"], ".ppt": [b"\xd0\xcf\x11\xe0"],
}


@dataclass
class Indicator:
    id: str
    title: str
    evidence: str
    points: int


@dataclass
class ScanResult:
    name: str
    path: str | None
    size: int
    extension: str
    entropy: float | None
    entropy_mode: str
    modified_at: float | None
    risk: int
    severity: str
    verdict: str
    indicators: list[Indicator] = field(default_factory=list)
    ml: dict | None = None

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["id"] = f"{self.path or self.name}:{int(self.modified_at or 0)}:{self.size}"
        return data


ML_EVIDENCE_PROBABILITY = 0.75
_VERDICTS = {
    "critical": "Likely ransomware activity",
    "high": "Suspicious: investigate",
    "medium": "Unusual: review",
    "low": "No ransomware indicators",
}


def severity_for(risk: int) -> str:
    return "critical" if risk >= 75 else "high" if risk >= 50 else "medium" if risk >= 25 else "low"


def _extensions(name: str) -> tuple[str, str]:
    """Return (last extension, the extension before it) in lower case."""
    suffixes = [s.lower() for s in Path(name).suffixes]
    last = suffixes[-1] if suffixes else ""
    inner = suffixes[-2] if len(suffixes) >= 2 else ""
    return last, inner


def _is_ransom_extension(ext: str) -> bool:
    bare = ext.lstrip(".")
    if not bare or f".{bare}" in COMPRESSED_EXTENSIONS or f".{bare}" in TEXT_EXTENSIONS or f".{bare}" in MAGIC:
        return False
    return any(marker == bare or (len(marker) > 4 and marker in bare) for marker in RANSOM_EXTENSION_MARKERS)


def _printable_ratio(sample: bytes) -> float:
    if not sample:
        return 1.0
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(sample)


def analyze(name: str, *, size: int, entropy: float | None, header: bytes, text_sample: str | None,
            path: str | None = None, modified_at: float | None = None, entropy_mode: str = "exact") -> ScanResult:
    """Score one file from its name, size, entropy and first bytes."""
    ext, inner_ext = _extensions(name)
    indicators: list[Indicator] = []

    ransom_ext = _is_ransom_extension(ext)
    if ransom_ext:
        indicators.append(Indicator("ransom_extension", "Ransomware-style file extension",
                                    f"Extension '{ext}' matches known ransomware renaming patterns"
                                    + (f" (original type '{inner_ext}')" if inner_ext else ""), 35))

    effective_ext = inner_ext if ransom_ext and inner_ext else ext
    expected = MAGIC.get(effective_ext)
    magic_mismatch = bool(expected and header and not any(header.startswith(sig) for sig in expected))

    if entropy is not None and entropy >= HIGH_ENTROPY and size >= 256:
        if effective_ext in COMPRESSED_EXTENSIONS and not ransom_ext and not magic_mismatch:
            indicators.append(Indicator("high_entropy_expected", "High entropy (normal for this file type)",
                                        f"{entropy:.2f} bits/byte; '{effective_ext}' files are normally compressed", 5))
        else:
            indicators.append(Indicator("high_entropy", "Encrypted-looking content",
                                        f"Shannon entropy {entropy:.2f} bits/byte (threshold {HIGH_ENTROPY}); "
                                        "plain documents are usually 3.5 to 6", 40))

    if magic_mismatch and expected:
        indicators.append(Indicator("magic_mismatch", "Content does not match the file type",
                                    f"A '{effective_ext}' file should start with {expected[0][:4]!r}, found {header[:4]!r}", 20))
    elif effective_ext in TEXT_EXTENSIONS and header and _printable_ratio(header[:1024]) < 0.7:
        indicators.append(Indicator("binary_in_text", "Text file contains binary data",
                                    f"Only {_printable_ratio(header[:1024]) * 100:.0f}% printable characters in a '{effective_ext}' file", 20))

    if RANSOM_NOTE_NAMES.search(Path(name).stem):
        indicators.append(Indicator("ransom_note_name", "Ransom-note file name", f"'{name}' matches common ransom-note names", 40))
    if text_sample:
        found = [word for word in RANSOM_NOTE_WORDS if word in text_sample.lower()]
        if len(found) >= 2:
            indicators.append(Indicator("ransom_note_text", "Ransom-note wording", "Contains: " + ", ".join(found[:5]), 40))

    risk = min(100, sum(item.points for item in indicators))
    severity = severity_for(risk)
    verdict = _VERDICTS[severity]
    return ScanResult(
        name=name, path=path, size=size, extension=ext, entropy=None if entropy is None else round(entropy, 3),
        entropy_mode=entropy_mode, modified_at=modified_at, risk=risk, severity=severity, verdict=verdict,
        indicators=indicators,
    )


def _text_sample(name: str, data: bytes) -> str | None:
    ext, _ = _extensions(name)
    if ext in TEXT_EXTENSIONS or ext in {".hta", ""} or RANSOM_NOTE_NAMES.search(Path(name).stem):
        return data[:65536].decode("utf-8", errors="ignore")
    return None


def scan_bytes(name: str, data: bytes) -> ScanResult:
    """Scan an uploaded file held in memory."""
    safe_name = Path(name.replace("\\", "/")).name or "upload"
    result = analyze(safe_name, size=len(data), entropy=shannon_entropy(data) if data else 0.0,
                     header=data[:HEADER_BYTES], text_sample=_text_sample(safe_name, data), modified_at=time.time())
    return _with_ml(result, lambda model: model.score_data(safe_name, data))


def _with_ml(result: ScanResult, scorer) -> ScanResult:
    """Add the machine-learning opinion. A confident ML verdict adds evidence when the rules saw little."""
    try:
        from engine.ml import file_model

        result.ml = scorer(file_model)
    except Exception:  # the model is optional; rules still work
        result.ml = None
    ml = result.ml
    if ml and result.risk < 50 and ml["probability"] >= ML_EVIDENCE_PROBABILITY:
        points = 35 if ml["probability"] >= 0.9 else 20
        why = "; ".join(ml.get("reasons") or []) or "pattern learned from ransomware samples"
        result.indicators.append(Indicator("ml_model", "Machine-learning model: likely ransomware",
                                           f"Random-forest probability {ml['probability']:.2f} ({why})", points))
        result.risk = min(100, result.risk + points)
        result.severity = severity_for(result.risk)
        result.verdict = _VERDICTS[result.severity]
    return result


def scan_path(path: Path) -> ScanResult | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    measurement = measure_file_entropy(path, max_exact_bytes=SCAN_EXACT_MAX_BYTES, segment_bytes=SCAN_SEGMENT_BYTES)
    try:
        with path.open("rb") as handle:
            head = handle.read(65536)
    except OSError:
        head = b""
    result = analyze(path.name, size=stat.st_size, entropy=measurement.entropy, header=head[:HEADER_BYTES],
                     text_sample=_text_sample(path.name, head), path=str(path), modified_at=stat.st_mtime,
                     entropy_mode=measurement.mode)
    return _with_ml(result, lambda model: model.score_path(path))


_cache: dict[tuple[str, int, int], ScanResult] = {}


def scan_folder(root: Path, *, now: float | None = None, limit: int = MAX_FOLDER_FILES, pause: float = 0.0) -> dict[str, object]:
    """Scan every regular file under `root` (bounded), newest first, with burst detection.

    `limit` caps how many of the newest files are analysed. `pause` sleeps between uncached files so a
    background scan leaves the web server responsive."""
    now = time.time() if now is None else now
    if not root.exists():
        return {"available": False, "root": str(root), "detail": f"Watch folder does not exist: {root}", "files": [], "summary": {}}

    entries: list[tuple[float, Path]] = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            if filename == ".gitkeep":
                continue
            file_path = Path(dirpath) / filename
            try:
                if file_path.is_symlink() or not file_path.is_file():
                    continue
                entries.append((file_path.stat().st_mtime, file_path))
            except OSError:
                continue
    entries.sort(key=lambda item: item[0], reverse=True)
    limit = max(1, min(limit, MAX_FOLDER_FILES))
    truncated = len(entries) > limit

    results: list[ScanResult] = []
    for mtime, file_path in entries[:limit]:
        try:
            key = (str(file_path), int(mtime * 1000), file_path.stat().st_size)
        except OSError:
            continue
        result = _cache.get(key)
        if result is None:
            result = scan_path(file_path)
            if result is None:
                continue
            _cache[key] = result
            if pause:
                time.sleep(pause)
        results.append(result)
    if len(_cache) > 5000:
        _cache.clear()

    recent_high = [r for r in results if r.modified_at and now - r.modified_at <= BURST_WINDOW_SECONDS
                   and any(i.id == "high_entropy" for i in r.indicators)]
    burst = len(recent_high) >= BURST_MIN_FILES
    files = []
    for result in results:
        data = result.to_dict()
        if burst and result in recent_high:
            data["indicators"] = list(data["indicators"]) + [asdict(Indicator(
                "entropy_burst", "Mass encryption burst",
                f"{len(recent_high)} encrypted-looking files changed in the last {BURST_WINDOW_SECONDS} s", 25))]
            data["risk"] = min(100, int(data["risk"]) + 25)
            data["severity"] = severity_for(int(data["risk"]))
        data["relative_path"] = os.path.relpath(result.path or result.name, root)
        files.append(data)

    flagged = [f for f in files if int(f["risk"]) >= 50]
    return {
        "available": True,
        "root": str(root),
        "truncated": truncated,
        "files": files,
        "summary": {
            "file_count": len(files),
            "flagged_count": len(flagged),
            "high_entropy_count": sum(1 for r in results if r.entropy is not None and r.entropy >= HIGH_ENTROPY),
            "recent_high_entropy_count": len(recent_high),
            "burst_detected": burst,
            "max_risk": max((int(f["risk"]) for f in files), default=0),
            "scanned_at": now,
        },
    }
