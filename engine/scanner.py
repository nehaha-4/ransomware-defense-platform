"""Quick file scanner: on-demand ransomware indicators for one file or a folder.

This is a lightweight, explainable companion to the full streaming pipeline
(watcher -> Redis -> features -> detection). It needs no PostgreSQL, Redis or
background worker, so it can demonstrate detection live: drop a file into the
dashboard, or into the watch folder, and see why it is (or is not) flagged.

Indicators (each one is reported with its evidence and points):

* high Shannon entropy (>= 7.5 bits/byte) in a file type that is normally not
  compressed, which is typical of encrypted content;
* a ransomware-style extension (``.locked``, ``.encrypted``, ``.wncry``, ...);
* file content that does not match its extension's magic bytes, or whose first
  bytes are scrambled;
* a file that starts normally but is damaged inside (engine/structure.py), which is
  how partly encrypted files look;
* an unknown extension added behind a normal one (``report.docx.x7f2``);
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
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path

from engine.monitoring.fs.entropy import measure_file_entropy, shannon_entropy
from engine.structure import Structure, check_bytes, check_path, looks_random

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
# Program code. Ransom notes are never written as code, but security tools quote their wording.
CODE_EXTENSIONS = {".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".css", ".java", ".c", ".cpp"}
# Other everyday types: together with the sets above, the extensions a normal file is expected to have.
OTHER_KNOWN_EXTENSIONS = {".bmp", ".tif", ".tiff", ".svg", ".epub", ".oxps", ".xps", ".dwg", ".dxf", ".eps", ".ps1", ".ics", ".odp",
                          ".docm", ".xlsm", ".pptm", ".heic", ".wav", ".wma", ".wmv", ".flac", ".aac", ".pst", ".ost", ".mdb", ".accdb",
                          ".db", ".sqlite", ".psd", ".ai", ".pub", ".one", ".msg", ".eml", ".tar", ".bin", ".dat", ".vsdx", ".ipynb"}
# Endings that people and ordinary programs do put behind another extension.
HARMLESS_ENDINGS = {".bak", ".old", ".orig", ".backup", ".save", ".copy", ".tmp", ".part", ".partial", ".crdownload", ".download", ".gpg", ".pgp",
                    ".asc", ".sig", ".p7m", ".p7s", ".aes", ".age", ".kdbx", ".md5", ".sha1", ".sha256", ".torrent", ".url", ".lnk", ".icloud",
                    ".map", ".meta", ".conf", ".cfg", ".lock", ".swp", ".rdp-restore", ".quarantine", ".identifier", ".in", ".template", ".example"}
ENCRYPTED_CONTENT_IDS = {"high_entropy", "header_scrambled", "partly_scrambled"}
# A ransom note speaks to its victim; an article about ransomware uses the same words without doing so.
VICTIM_WORDING = re.compile(
    r"(your|all)\s+(\w+[\s,]+){0,6}?(files|documents|data|photos|databases|network|servers?|backups?)\b[^.!?\n]{0,60}?\b(encrypted|locked|stolen|downloaded|crypted)"
    r"|to\s+(get|decrypt|recover|restore|unlock)\s+(back\s+)?(all\s+)?your|decrypt your files|you\s+(must|have to|need to|should)\s+pay|your\s+(personal\s+|unique\s+)?id\s*:"
    r"|contact us|if you (do not|don't) pay", re.IGNORECASE)

MAGIC = {
    ".pdf": [b"%PDF"],
    ".png": [b"\x89PNG"],
    ".jpg": [b"\xff\xd8\xff"], ".jpeg": [b"\xff\xd8\xff"],
    ".gif": [b"GIF8"],
    ".zip": [b"PK\x03\x04", b"PK\x05\x06"], ".docx": [b"PK\x03\x04"], ".xlsx": [b"PK\x03\x04"],
    ".pptx": [b"PK\x03\x04"], ".odt": [b"PK\x03\x04"], ".jar": [b"PK\x03\x04"],
    ".exe": [b"MZ"], ".dll": [b"MZ"],
    ".7z": [b"7z\xbc\xaf\x27\x1c"], ".gz": [b"\x1f\x8b"], ".rar": [b"Rar!"],
    ".epub": [b"PK\x03\x04"], ".oxps": [b"PK\x03\x04"], ".ods": [b"PK\x03\x04"], ".apk": [b"PK\x03\x04"],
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


def _is_known_extension(ext: str) -> bool:
    return ext in COMPRESSED_EXTENSIONS or ext in TEXT_EXTENSIONS or ext in MAGIC or ext in OTHER_KNOWN_EXTENSIONS


def effective_extension(name: str) -> tuple[str, bool]:
    """(the extension the content should have, True if an unknown ending was added behind a known one).

    ``plan.docx.x7f2`` -> (".docx", True); also sees through ``plan.docx.id-1A2B.[mail@host].x7f2``."""
    suffixes = [s.lower() for s in Path(name).suffixes]
    if not suffixes:
        return "", False
    last = suffixes[-1]
    if _is_known_extension(last):
        return last, False
    if last in HARMLESS_ENDINGS or re.fullmatch(r"\.\d{1,3}", last) or " " in last:
        return (suffixes[-2], False) if len(suffixes) > 1 and _is_known_extension(suffixes[-2]) and last in {".bak", ".old", ".orig", ".backup", ".copy"} else (last, False)
    for earlier in reversed(suffixes[:-1]):
        if _is_known_extension(earlier):
            return earlier, True
    return last, False


def _printable_ratio(sample: bytes) -> float:
    if not sample:
        return 1.0
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(sample)


def analyze(name: str, *, size: int, entropy: float | None, header: bytes, text_sample: str | None,
            path: str | None = None, modified_at: float | None = None, entropy_mode: str = "exact",
            structure: Structure | None = None) -> ScanResult:
    """Score one file from its name, size, entropy, first bytes and the check of its inner structure."""
    ext, inner_ext = _extensions(name)
    indicators: list[Indicator] = []

    ransom_ext = _is_ransom_extension(ext)
    effective_ext, appended = effective_extension(name)
    if ransom_ext:
        indicators.append(Indicator("ransom_extension", "Ransomware-style file extension",
                                    f"Extension '{ext}' matches known ransomware renaming patterns"
                                    + (f" (original type '{inner_ext}')" if inner_ext else ""), 35))
    elif appended:
        indicators.append(Indicator("appended_extension", "Unknown ending added to the file name",
                                    f"'{ext}' was put behind '{effective_ext}', the way ransomware renames files", 20))

    if structure is None:
        structure = check_bytes(header, text=effective_ext in TEXT_EXTENSIONS, size=max(size, len(header)))
    recognised = structure.kind is not None
    expected = MAGIC.get(effective_ext)
    magic_mismatch = bool(expected and header and not any(header.startswith(sig) for sig in expected))
    start_scrambled = not recognised and looks_random(header[:HEADER_BYTES]) and bool(expected or effective_ext in TEXT_EXTENSIONS)
    protected_office = structure.kind == "ole" and "EncryptedPackage".encode("utf-16-le") in (header + structure.sample)

    if entropy is not None and entropy >= HIGH_ENTROPY and size >= 256:
        if recognised and structure.state != "broken":
            indicators.append(Indicator("high_entropy_expected", "High entropy (normal for this file type)",
                                        f"{entropy:.2f} bits/byte; the content is a healthy '{structure.kind}' file, which is normally compressed", 5))
        elif recognised and structure.kind != "text":
            pass  # damaged inside: reported below
        else:
            indicators.append(Indicator("high_entropy", "Encrypted-looking content",
                                        f"Shannon entropy {entropy:.2f} bits/byte (threshold {HIGH_ENTROPY}); "
                                        "plain documents are usually 3.5 to 6", 40))

    if start_scrambled:
        indicators.append(Indicator("header_scrambled", "Start of the file is scrambled",
                                    f"The first bytes of a '{effective_ext}' file are always recognisable; here they are random data", 45))
    elif magic_mismatch and expected and not protected_office:
        points = 10 if recognised else 20
        indicators.append(Indicator("magic_mismatch", "Content does not match the file type",
                                    f"A '{effective_ext}' file should start with {expected[0][:4]!r}, found {header[:4]!r}"
                                    + (f" (looks like a normal '{structure.kind}' file)" if recognised else ""), points))
    elif effective_ext in TEXT_EXTENSIONS and header and _printable_ratio(header[:1024]) < 0.7 and not header.startswith((b"\xff\xfe", b"\xfe\xff")):
        indicators.append(Indicator("binary_in_text", "Text file contains binary data",
                                    f"Only {_printable_ratio(header[:1024]) * 100:.0f}% printable characters in a '{effective_ext}' file", 20))

    if structure.state == "broken":
        indicators.append(Indicator("partly_scrambled", "Parts of the file are scrambled",
                                    f"The file starts like a normal '{structure.kind}' file, but {structure.detail}", 55))
    elif structure.state == "truncated":
        indicators.append(Indicator("incomplete_file", "The file is incomplete", f"{structure.detail[:1].upper()}{structure.detail[1:]} (for example a cut-off download)", 10))

    if RANSOM_NOTE_NAMES.search(Path(name).stem):
        indicators.append(Indicator("ransom_note_name", "Ransom-note file name", f"'{name}' matches common ransom-note names", 40))
    if text_sample:
        found = [word for word in RANSOM_NOTE_WORDS if word in text_sample.lower()]
        if len(found) >= 2:
            readable_code = effective_ext in CODE_EXTENSIONS and _printable_ratio(header) >= 0.9
            if VICTIM_WORDING.search(text_sample) and not readable_code:
                indicators.append(Indicator("ransom_note_text", "Ransom-note wording", "Contains: " + ", ".join(found[:5]), 40))
            else:
                indicators.append(Indicator("ransom_topic", "Text about ransomware",
                                            "Mentions " + ", ".join(found[:5]) + (" in program code, not in a note to the reader" if readable_code
                                                                                  else ", but does not threaten the reader"), 5))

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
    structure = check_bytes(data, text=effective_extension(safe_name)[0] in TEXT_EXTENSIONS)
    result = analyze(safe_name, size=len(data), entropy=shannon_entropy(data) if data else 0.0,
                     header=data[:HEADER_BYTES], text_sample=_text_sample(safe_name, data), modified_at=time.time(),
                     structure=structure)
    return _with_ml(result, lambda model: model.score_data(safe_name, data, structure))


def ml_points(risk: int, probability: float) -> int:
    """How much a confident model adds when the rules alone saw too little to hold the file."""
    if risk >= 50 or probability < ML_EVIDENCE_PROBABILITY:
        return 0
    return 35 if probability >= 0.9 else 20


def _with_ml(result: ScanResult, scorer) -> ScanResult:
    """Add the machine-learning opinion. A confident ML verdict adds evidence when the rules saw little."""
    try:
        from engine.ml import file_model

        result.ml = scorer(file_model)
    except Exception:  # the model is optional; rules still work
        result.ml = None
    ml = result.ml
    points = ml_points(result.risk, ml["probability"]) if ml else 0
    if _extensions(result.name)[0] in CODE_EXTENSIONS and {item.id for item in result.indicators} == {"ransom_topic"}:
        points = 0  # the model reacts to the quoted wording only
    if ml and points:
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
    structure = check_path(path, text=effective_extension(path.name)[0] in TEXT_EXTENSIONS)
    result = analyze(path.name, size=stat.st_size, entropy=measurement.entropy, header=head[:HEADER_BYTES],
                     text_sample=_text_sample(path.name, head), path=str(path), modified_at=stat.st_mtime,
                     entropy_mode=measurement.mode, structure=structure)
    return _with_ml(result, lambda model: model.score_path(path, structure))


_cache: dict[tuple[str, int, int], ScanResult] = {}


def scan_folder(root: Path, *, now: float | None = None, limit: int = MAX_FOLDER_FILES, pause: float | Callable[[], None] = 0.0) -> dict[str, object]:
    """Scan every regular file under `root` (bounded), newest first, with burst detection.

    `limit` caps how many of the newest files are analysed. `pause` (seconds, or a function to call) sleeps between uncached files so a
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
            if callable(pause):
                pause()
            elif pause:
                time.sleep(pause)
        results.append(result)
    if len(_cache) > 5000:
        _cache.clear()

    recent_high = [r for r in results if r.modified_at and now - r.modified_at <= BURST_WINDOW_SECONDS
                   and any(i.id in ENCRYPTED_CONTENT_IDS for i in r.indicators)]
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
