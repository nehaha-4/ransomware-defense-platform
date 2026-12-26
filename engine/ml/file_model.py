"""Machine-learning file classifier: a random forest written in pure Python.

It scores a file as "ransomware-encrypted / ransom note" versus "normal" from 21
content, structure and name features. It runs next to the rule-based score in
engine/scanner.py, so every file gets two opinions.

Why pure Python: the one-click Windows build must work without NumPy or
scikit-learn. The forest is small (40 trees, depth 8) and prediction takes well
under a millisecond.

Training data: measurements of real files from the NapierOne research data set (everyday
documents, photos, archives, and the same kinds of files after real ransomware had
encrypted them), of real files that were partly scrambled for training, and of generated
files that add what the data set does not contain (ransom notes and harmless look-alikes).
The figures shown to the user come from other real files and from ransomware families that
were kept out of the training.
"""

from __future__ import annotations

import base64
import gzip
import io
import json
import math
import random
import time
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from engine.scanner import (
    COMPRESSED_EXTENSIONS, MAGIC, RANSOM_NOTE_NAMES, RANSOM_NOTE_WORDS, TEXT_EXTENSIONS, VICTIM_WORDING, _extensions, _is_ransom_extension,
    effective_extension,
)
from engine.structure import Structure, check_bytes, check_path, looks_random

MODEL_VERSION = "file-rf-3"
SAMPLE_BYTES = 65536
FEATURES = [
    ("entropy_head", "Entropy of the first 4 KB"),
    ("entropy_tail", "Entropy of the last 4 KB"),
    ("entropy_sample", "Entropy of the sampled content"),
    ("chi_square", "Byte-distribution uniformity (chi-square, log)"),
    ("printable_head", "Printable characters at the start"),
    ("printable_tail", "Printable characters at the end"),
    ("magic_match", "File signature matches the extension"),
    ("ext_compressed", "Extension is normally compressed"),
    ("ext_text", "Extension is a text type"),
    ("ransom_extension", "Ransomware-style extension"),
    ("note_name", "Ransom-note style file name"),
    ("note_words", "Ransom-note words in the text"),
    ("log_size", "File size (log2 bytes)"),
    ("double_extension", "Double extension (e.g. .pdf.locked)"),
    ("trailer_match", "File ends the way this type should end"),
    ("structure", "Inner structure is healthy"),
    ("recognised", "Content is a known file type"),
    ("random_share", "Share of the file that looks random"),
    ("entropy_first_kb", "Entropy of the first 1 KB"),
    ("appended_extension", "Unknown ending added behind a known extension"),
    ("note_threat", "Text threatens the reader"),
]
# How intact files of a type end: ZIP-based files end with the central directory,
# JPEG with FFD9, PNG with IEND, PDF with %%EOF. Encryption destroys the ending.
TRAILERS = {
    ".zip": [b"PK\x05\x06"], ".docx": [b"PK\x05\x06"], ".xlsx": [b"PK\x05\x06"], ".pptx": [b"PK\x05\x06"],
    ".odt": [b"PK\x05\x06"], ".ods": [b"PK\x05\x06"], ".jar": [b"PK\x05\x06"], ".apk": [b"PK\x05\x06"],
    ".jpg": [b"\xff\xd9"], ".jpeg": [b"\xff\xd9"], ".png": [b"IEND"], ".pdf": [b"%%EOF"], ".gif": [b"\x3b"],
}
BUNDLED = Path(__file__).with_name("file_model.json")
REAL_ROWS = Path(__file__).with_name("real_file_rows.json.gz")


# --------------------------------------------------------------------------- features

def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in Counter(data).values())


def _printable(data: bytes) -> float:
    if not data:
        return 1.0
    return sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13)) / len(data)


def _chi_square(data: bytes) -> float:
    if len(data) < 256:
        return 10.0
    expected = len(data) / 256
    counts = Counter(data)
    chi = sum((counts.get(i, 0) - expected) ** 2 / expected for i in range(256))
    return math.log10(1 + chi / len(data) * 256)


STRUCTURE_VALUE = {"ok": 1.0, "truncated": 0.7, "unknown": 0.5, "broken": 0.0}
RANDOM_WINDOWS = 24  # 4 KB blocks looked at, spread evenly over the file


def _window_offsets(size: int) -> list[int]:
    blocks = max(1, size // 4096)
    step = max(1, blocks / RANDOM_WINDOWS)
    return sorted({int(i * step) * 4096 for i in range(min(blocks, RANDOM_WINDOWS))})


def features_from_bytes(name: str, head: bytes, tail: bytes, size: int, *, structure: Structure, windows: list[bytes]) -> list[float]:
    """One number per entry of FEATURES, from the name, the content samples and the structure check."""
    ext, inner = _extensions(name)
    ransom = _is_ransom_extension(ext)
    effective, appended = effective_extension(name)
    expected = MAGIC.get(effective)
    magic = 0.5 if not expected or not head else (1.0 if any(head.startswith(sig) for sig in expected) else 0.0)
    sample = head + (tail if tail is not head else b"")
    text = sample[:SAMPLE_BYTES].decode("utf-8", errors="ignore").lower() if _printable(head[:2048]) > 0.85 else ""
    words = sum(1 for word in RANSOM_NOTE_WORDS if word in text)
    trailers = TRAILERS.get(effective)
    end = (tail or head)[-1024:]
    trailer = 0.5 if not trailers or not end else (1.0 if any(sig in end for sig in trailers) else 0.0)
    return [
        round(_entropy(head[:4096]), 4),
        round(_entropy((tail or head)[-4096:]), 4),
        round(_entropy(sample), 4),
        round(_chi_square(sample), 4),
        round(_printable(head[:2048]), 4),
        round(_printable((tail or head)[-2048:]), 4),
        magic,
        1.0 if effective in COMPRESSED_EXTENSIONS else 0.0,
        1.0 if effective in TEXT_EXTENSIONS else 0.0,
        1.0 if ransom else 0.0,
        1.0 if RANSOM_NOTE_NAMES.search(Path(name).stem) else 0.0,
        float(min(words, 6)),
        round(math.log2(max(size, 1)), 4),
        1.0 if inner and inner != ext and (inner in MAGIC or inner in TEXT_EXTENSIONS or inner in COMPRESSED_EXTENSIONS) else 0.0,
        trailer,
        STRUCTURE_VALUE[structure.state],
        1.0 if structure.kind else 0.0,
        round(sum(1 for w in windows if looks_random(w)) / max(1, len(windows)), 3),
        round(_entropy(head[:1024]), 4),
        1.0 if appended or ransom else 0.0,
        1.0 if words and VICTIM_WORDING.search(text) else 0.0,
    ]


def features_from_path(path: Path, structure: Structure | None = None) -> list[float] | None:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            head = handle.read(SAMPLE_BYTES)
            if size > SAMPLE_BYTES * 2:
                handle.seek(size - SAMPLE_BYTES)
                tail = handle.read(SAMPLE_BYTES)
            else:
                tail = head[len(head) // 2:] if size > SAMPLE_BYTES else head
            windows = []
            for offset in _window_offsets(size):
                handle.seek(offset)
                windows.append(handle.read(4096))
    except OSError:
        return None
    if structure is None:
        structure = check_path(path, text=effective_extension(path.name)[0] in TEXT_EXTENSIONS)
    return features_from_bytes(path.name, head, tail, size, structure=structure, windows=windows)


def features_from_data(name: str, data: bytes, structure: Structure | None = None) -> list[float]:
    head = data[:SAMPLE_BYTES]
    tail = data[-SAMPLE_BYTES:] if len(data) > SAMPLE_BYTES * 2 else (data[len(data) // 2:] if len(data) > SAMPLE_BYTES else head)
    if structure is None:
        structure = check_bytes(data, text=effective_extension(name)[0] in TEXT_EXTENSIONS)
    return features_from_bytes(name, head, tail, len(data), structure=structure, windows=[data[o:o + 4096] for o in _window_offsets(len(data))])


# --------------------------------------------------------------------------- random forest

def _gini(pos: float, total: float) -> float:
    if total <= 0:
        return 0.0
    p = pos / total
    return 2 * p * (1 - p)


def _build(rows: list[list[float]], labels: list[int], idx: list[int], depth: int, rng: random.Random,
           max_depth: int, min_leaf: int, n_features: int, importance: list[float]) -> list:
    pos = sum(labels[i] for i in idx)
    total = len(idx)
    if depth >= max_depth or total < 2 * min_leaf or pos == 0 or pos == total:
        return [pos / total]
    parent = _gini(pos, total)
    best = None
    for f in rng.sample(range(len(rows[0])), n_features):
        values = sorted({rows[i][f] for i in idx})
        if len(values) < 2:
            continue
        step = max(1, len(values) // 12)
        for k in range(step, len(values), step):
            threshold = (values[k - 1] + values[k]) / 2
            lp = lt = 0
            for i in idx:
                if rows[i][f] <= threshold:
                    lt += 1
                    lp += labels[i]
            rt = total - lt
            if lt < min_leaf or rt < min_leaf:
                continue
            score = (lt * _gini(lp, lt) + rt * _gini(pos - lp, rt)) / total
            if best is None or score < best[0]:
                best = (score, f, threshold)
    if best is None or best[0] >= parent:
        return [pos / total]
    _score, f, threshold = best
    importance[f] += (parent - best[0]) * total
    left = [i for i in idx if rows[i][f] <= threshold]
    right = [i for i in idx if rows[i][f] > threshold]
    return [f, threshold,
            _build(rows, labels, left, depth + 1, rng, max_depth, min_leaf, n_features, importance),
            _build(rows, labels, right, depth + 1, rng, max_depth, min_leaf, n_features, importance)]


def _predict_tree(node: list, row: list[float]) -> float:
    while len(node) == 4:
        node = node[2] if row[int(node[0])] <= node[1] else node[3]
    return node[0]


@dataclass
class FileModel:
    trees: list[list]
    meta: dict[str, Any]

    def probability(self, row: list[float]) -> float:
        return sum(_predict_tree(tree, row) for tree in self.trees) / len(self.trees)

    def explain(self, row: list[float], p: float) -> list[str]:
        reasons = []
        f = dict(zip([name for name, _ in FEATURES], row))
        if f["structure"] == 0.0:
            reasons.append("the inside of the file is damaged although it starts normally")
        if f["entropy_sample"] >= 7.5 and not f["recognised"]:
            reasons.append(f"near-random content ({f['entropy_sample']:.2f} bits/byte)")
        if f["magic_match"] == 0.0:
            reasons.append("signature does not match the extension")
        if f["ransom_extension"]:
            reasons.append("ransomware-style extension")
        if f["appended_extension"] and not f["ransom_extension"]:
            reasons.append("unknown ending added to the file name")
        if (f["note_words"] >= 2 and f["note_threat"]) or f["note_name"]:
            reasons.append("ransom-note name or wording")
        if p < 0.5 and not reasons:
            reasons.append("content looks like a normal file of this type")
        return reasons[:3]

    def predict(self, row: list[float]) -> dict[str, Any]:
        p = self.probability(row)
        label = "ransomware" if p >= 0.5 else "normal"
        return {"probability": round(p, 3), "label": label, "model": MODEL_VERSION, "reasons": self.explain(row, p)}

    def to_json(self) -> dict[str, Any]:
        return {"version": MODEL_VERSION, "trees": self.trees, "meta": self.meta}


def train_forest(rows: list[list[float]], labels: list[int], *, n_trees: int = 40, max_depth: int = 8, min_leaf: int = 2,
                 seed: int = 7) -> tuple[list[list], list[float]]:
    rng = random.Random(seed)
    n_features = max(2, int(math.sqrt(len(rows[0]))) + 1)
    importance = [0.0] * len(rows[0])
    trees = []
    n = len(rows)
    for _ in range(n_trees):
        idx = [rng.randrange(n) for _ in range(n)]
        trees.append(_build(rows, labels, idx, 0, rng, max_depth, min_leaf, n_features, importance))
    total = sum(importance) or 1.0
    return trees, [round(v / total, 4) for v in importance]


# --------------------------------------------------------------------------- training data

_WORDS = ("project budget meeting report quarterly revenue customer invoice student marks attendance schedule "
          "hospital patient ward network server backup policy review draft final summary results table chapter "
          "introduction analysis method design testing conclusion reference appendix contract payment total").split()


def _text(rng: random.Random, n: int) -> str:
    lines = []
    while sum(len(line) for line in lines) < n:
        lines.append(" ".join(rng.choice(_WORDS) for _ in range(rng.randint(5, 14))).capitalize() + ".")
    return "\n".join(lines)[:n]


def _csv(rng: random.Random, n: int) -> str:
    rows = ["id,name,amount,date,status"]
    while sum(len(r) for r in rows) < n:
        rows.append(f"{rng.randint(1, 99999)},{rng.choice(_WORDS)},{rng.randint(10, 99999)}.{rng.randint(0, 99):02d},"
                    f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d},{rng.choice(['paid', 'due', 'void'])}")
    return "\n".join(rows)


def _zip(rng: random.Random, members: list[str], n: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for member in members:
            archive.writestr(member, _text(rng, n // len(members)) + _csv(rng, n // (2 * len(members))))
        if rng.random() < 0.5:
            archive.writestr("media/image1.png", b"\x89PNG\r\n\x1a\n" + rng.randbytes(rng.randint(500, max(600, n))))
    return buf.getvalue()


def _office(rng: random.Random, kind: str, n: int) -> bytes:
    members = {"docx": ["[Content_Types].xml", "word/document.xml", "word/styles.xml"],
               "xlsx": ["[Content_Types].xml", "xl/workbook.xml", "xl/worksheets/sheet1.xml"],
               "pptx": ["[Content_Types].xml", "ppt/presentation.xml", "ppt/slides/slide1.xml"]}[kind]
    return _zip(rng, members, n)


def _pdf(rng: random.Random, n: int) -> bytes:
    parts = [b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"]
    obj = 1
    while sum(len(p) for p in parts) < n:
        stream = zlib.compress(_text(rng, rng.randint(800, 4000)).encode())
        parts.append(f"{obj} 0 obj\n<< /Length {len(stream)} /Filter /FlateDecode >>\nstream\n".encode() + stream + b"\nendstream\nendobj\n")
        obj += 1
    parts.append(b"xref\n0 " + str(obj).encode() + b"\ntrailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n")
    return b"".join(parts)


def _png_file(rng: random.Random, pixels: bytes) -> bytes:
    def chunk(name: bytes, body: bytes) -> bytes:
        return len(body).to_bytes(4, "big") + name + body + zlib.crc32(name + body).to_bytes(4, "big")

    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", rng.randbytes(8) + b"\x08\x02\0\0\0") + chunk(b"IDAT", pixels) + chunk(b"IEND", b"")


def _png(rng: random.Random, n: int) -> bytes:
    return _png_file(rng, zlib.compress(bytes(rng.randint(0, 40) + (i % 7) * 30 for i in range(n * 2)), 6))


def _jpeg(rng: random.Random, n: int) -> bytes:
    def section(marker: int, body: bytes) -> bytes:
        return bytes([0xFF, marker]) + (len(body) + 2).to_bytes(2, "big") + body

    exif = section(0xE1, b"Exif\x00\x00Canon EOS 200D " + _text(rng, 200).encode())
    tables = section(0xDB, b"\0" + bytes(range(1, 65))) + section(0xC4, bytes(range(0, 29)))
    scan = section(0xDA, bytes(10)) + rng.randbytes(n).replace(b"\xff", b"\xff\x00")
    return b"\xff\xd8" + exif + tables + scan + b"\xff\xd9" + (b"\x00" * rng.randint(0, 3))


def _password_office(rng: random.Random, n: int) -> bytes:
    """What Office writes for a password-protected document: an OLE container around the encrypted package."""
    import struct

    blocks = max(8, min(n // 512, 120))
    end, free = 0xFFFFFFFE, 0xFFFFFFFF
    header = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16) + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
    header += struct.pack("<9I", 0, 1, 1, 0, 4096, end, 0, end, 0) + struct.pack("<109I", 0, *[free] * 108)
    fat = [0xFFFFFFFD, end] + [i + 3 for i in range(blocks - 1)] + [end]
    entries = b""
    for name, kind, start, size in (("Root Entry", 5, end, 0), ("EncryptedPackage", 2, 2, blocks * 512), ("EncryptionInfo", 2, end, 0), ("", 0, 0, 0)):
        raw = name.encode("utf-16-le")
        entries += raw.ljust(64, b"\0") + struct.pack("<HBB", len(raw) + 2 if raw else 0, kind, 1) + struct.pack("<3I", free, free, free) + bytes(36) + struct.pack("<III", start, size, 0)
    return header + struct.pack("<128I", *fat, *[free] * (128 - len(fat))) + entries + rng.randbytes(blocks * 512)


def _media(rng: random.Random, n: int) -> tuple[str, bytes]:
    kind = rng.choice(["mp4", "mp3", "mkv", "webp", "png_raw", "zip_photos", "m4a"])
    body = rng.randbytes(n)
    if kind == "mp4":
        return ".mp4", b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + body
    if kind == "m4a":
        return ".m4a", b"\x00\x00\x00\x20ftypM4A \x00\x00\x00\x00" + body
    if kind == "mp3":
        return ".mp3", b"ID3\x04\x00\x00\x00\x00\x00\x23TIT2\x00\x00\x00\x0aMy song" + body
    if kind == "mkv":
        return ".mkv", b"\x1a\x45\xdf\xa3" + body
    if kind == "webp":
        return ".webp", b"RIFF" + len(body).to_bytes(4, "little") + b"WEBPVP8 " + body
    if kind == "png_raw":
        return ".png", _png_file(rng, body)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as archive:
        for i in range(rng.randint(1, 6)):
            archive.writestr(f"IMG_{i:04d}.jpg", _jpeg(rng, max(500, n // 4)))
    return ".zip", buf.getvalue()


def _note(rng: random.Random) -> str:
    lines = [
        "!!! ALL YOUR FILES HAVE BEEN ENCRYPTED !!!",
        "Your documents, photos and databases are locked with a strong algorithm.",
        f"To get the private key and the decryption tool you must pay {rng.randint(1, 9) / 10} bitcoin.",
        "Download the tor browser and open our .onion site. Do not rename files.",
        "If you do not pay in 72 hours the price doubles. Your files have been encrypted.",
        f"Your ID: {rng.randbytes(8).hex()}",
    ]
    rng.shuffle(lines)
    return "\n".join(lines[: rng.randint(3, 6)])


def _encrypt(rng: random.Random, data: bytes) -> bytes:
    return rng.randbytes(len(data))


def generate_samples(count: int = 2400, seed: int = 2026) -> list[tuple[str, bytes, int, str]]:
    """(file name, content, label 1=ransomware/0=normal, sample type)."""
    rng = random.Random(seed)
    docs = ["report", "budget_2026", "marks", "invoice_114", "thesis_chapter2", "minutes", "payroll", "notes", "photo_0193"]
    ransom_ext = [".locked", ".encrypted", ".crypt", ".lockbit", ".akira", ".ryk", ".enc", ".wncry"]
    samples: list[tuple[str, bytes, int, str]] = []

    def normal() -> tuple[str, bytes, str]:
        kind = rng.choice(["txt", "csv", "code", "docx", "xlsx", "pptx", "pdf", "png", "jpg", "jpg", "gz", "zip", "b64", "news",
                           "html", "media", "media", "media"])
        n = rng.randint(1500, 60000)
        base = rng.choice(docs)
        if kind == "txt":
            return f"{base}.txt", _text(rng, n).encode(), "normal text"
        if kind == "csv":
            return f"{base}.csv", _csv(rng, n).encode(), "normal spreadsheet export"
        if kind == "code":
            return rng.choice(["app.py", "main.js", "style.css", "query.sql"]), ("def f(x):\n    return x * 2\n" * (n // 30)).encode(), "source code"
        if kind in {"docx", "xlsx", "pptx"}:
            return f"{base}.{kind}", _office(rng, kind, n), "Office document (compressed)"
        if kind == "pdf":
            return f"{base}.pdf", _pdf(rng, n), "PDF document"
        if kind == "png":
            return f"{base}.png", _png(rng, n // 3), "PNG image"
        if kind == "jpg":
            return f"{base}.jpg", _jpeg(rng, n), "JPEG photo"
        if kind == "gz":
            return f"{base}.log.gz", gzip.compress(_text(rng, n).encode()), "gzip archive"
        if kind == "zip":
            return f"{base}.zip", _zip(rng, ["a.txt", "b.csv"], n), "ZIP archive"
        if kind == "media":
            ext, data = _media(rng, n)
            return f"{base}{ext}", data, "photo, video or music (compressed)"
        if kind == "b64":
            return f"{base}.txt", base64.b64encode(rng.randbytes(n // 2)), "base64 text (hard case)"
        if kind == "html":
            return "index.html", ("<html><body><p>" + _text(rng, n) + "</p></body></html>").encode(), "web page"
        news = _text(rng, n // 2) + "\nThe price of bitcoin rose today while analysts discussed the market.\n" + _text(rng, n // 2)
        return f"news_{base}.txt", news.encode(), "news mentioning bitcoin (hard case)"

    def malicious() -> tuple[str, bytes, str]:
        name, original, okind = normal()
        while okind.startswith("photo, video") and rng.random() < 0.8:
            name, original, okind = normal()
        kind = rng.choice(["full_ext", "full_ext", "same_name", "keep_header", "intermittent", "note", "note_plain", "text_enc"])
        if kind == "full_ext":
            return name + rng.choice(ransom_ext), _encrypt(rng, original), "encrypted + ransomware extension"
        if kind == "same_name":
            return name, _encrypt(rng, original), "encrypted in place (original name)"
        if kind == "keep_header":
            return name, original[:16] + _encrypt(rng, original[16:]), "encrypted, header preserved"
        if kind == "intermittent":
            doc = _office(rng, rng.choice(["docx", "xlsx"]), rng.randint(20000, 80000))
            block = 4096
            out = bytearray(doc[:block])
            for start in range(block, len(doc), block):
                chunk = doc[start:start + block]
                out += _encrypt(rng, chunk) if (start // block) % 2 else chunk
            out[-2048:] = rng.randbytes(2048)
            return f"{rng.choice(docs)}.docx", bytes(out), "intermittent encryption (header kept)"
        if kind == "note":
            return rng.choice(["HOW_TO_DECRYPT.txt", "README_FOR_DECRYPT.txt", "RESTORE_MY_FILES.txt", "_readme.txt", "!!!README!!!.hta"]), \
                _note(rng).encode(), "ransom note"
        if kind == "note_plain":
            return rng.choice(["info.txt", "message.txt", "read_me_now.txt"]), _note(rng).encode(), "ransom note (plain name)"
        return f"{rng.choice(docs)}.txt", _encrypt(rng, original), "encrypted text file"

    for i in range(count):
        if i % 2:
            name, data, kind = malicious()
            samples.append((name, data, 1, kind))
        else:
            name, data, kind = normal()
            samples.append((name, data, 0, kind))
    return samples


# --------------------------------------------------------------------------- train / evaluate

def _metrics(truth: list[int], pred: list[int]) -> dict[str, Any]:
    tp = sum(1 for t, p in zip(truth, pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(truth, pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(truth, pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(truth, pred) if t == 1 and p == 0)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "accuracy": round((tp + tn) / max(1, len(truth)), 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
        "confusion": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
    }


def _rules_only(name: str, data: bytes) -> int:
    from engine.scanner import HEADER_BYTES, _text_sample, analyze

    return analyze(name, size=len(data), entropy=_entropy(data), header=data[:HEADER_BYTES], text_sample=_text_sample(name, data),
                   structure=check_bytes(data, text=effective_extension(name)[0] in TEXT_EXTENSIONS)).risk


def load_real_rows() -> list[dict[str, Any]]:
    """Measurements (not the files) of real files from the NapierOne research data set, see docs/real-file-evaluation.md.

    Each row: ``x`` the numbers of FEATURES, ``y`` 1 = encrypted, ``kind``, ``split`` train/test, ``rules`` the rule score.
    The test rows come from ransomware families and documents that are in no training row."""
    try:
        with gzip.open(REAL_ROWS, "rt", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        return []
    if payload.get("features") != [fid for fid, _ in FEATURES]:
        return []
    kinds = payload["kinds"]
    return [{"x": x, "y": y, "kind": kinds[k], "split": "test" if t else "train", "rules": r} for x, y, k, t, r in payload["rows"]]


def train_and_evaluate(count: int = 2400, seed: int = 2026, n_trees: int = 40) -> FileModel:
    """Train on real files plus generated ones (which add ransom notes and look-alikes); measure on files kept aside."""
    from engine.ml.calibration import awkward_normal

    started = time.time()
    rng = random.Random(seed + 1)
    samples = generate_samples(count, seed)
    samples += [(name, data, 0, kind + " (generated)") for name, data, kind in (awkward_normal(rng) for _ in range(count // 8))]
    generated = [{"x": features_from_data(name, data), "y": label, "kind": kind, "rules": _rules_only(name, data)} for name, data, label, kind in samples]
    rng.shuffle(generated)
    cut = int(len(generated) * 0.75)
    real = load_real_rows()
    train = generated[:cut] + [r for r in real if r["split"] == "train"]
    generated_test, real_test = generated[cut:], [r for r in real if r["split"] == "test"]
    trees, importance = train_forest([r["x"] for r in train], [r["y"] for r in train], n_trees=n_trees, seed=seed)
    model = FileModel(trees=trees, meta={})

    def measure(rows: list[dict[str, Any]]) -> dict[str, Any]:
        truth = [r["y"] for r in rows]
        ml = [int(model.probability(r["x"]) >= 0.5) for r in rows]
        rules = [int(r["rules"] >= 50) for r in rows]
        per_type: dict[str, dict[str, int]] = {}
        for r, m, k in zip(rows, ml, rules):
            entry = per_type.setdefault(r["kind"], {"label": r["y"], "count": 0, "ml_correct": 0, "rules_correct": 0})
            entry["count"] += 1
            entry["ml_correct"] += int(m == r["y"])
            entry["rules_correct"] += int(k == r["y"])
        return {"files": len(rows), "ml": _metrics(truth, ml), "rules": _metrics(truth, rules),
                "per_type": [{"type": kind, **values} for kind, values in sorted(per_type.items())]}

    main = measure(real_test or generated_test)
    model.meta = {
        "algorithm": f"Random forest ({n_trees} trees, max depth 8, Gini impurity, bootstrap, sqrt features)",
        "trained_at": time.time(),
        "training_seconds": round(time.time() - started, 1),
        "samples": len(train) + main["files"],
        "train_samples": len(train),
        "test_samples": main["files"],
        "features": [{"id": fid, "label": label, "importance": importance[k]} for k, (fid, label) in enumerate(FEATURES)],
        "ml": main["ml"], "rules": main["rules"], "per_type": main["per_type"],
        "generated_test": measure(generated_test),
        "threshold": 0.5,
        "note": ("Measured on real everyday files and on files encrypted by 15 real ransomware families that are in no training file "
                 "(NapierOne research data set, Edinburgh Napier University). The files were scanned; no ransomware was run.")
        if real_test else "Measured on a held-out 25 % test set of generated files that the model never saw during training.",
    }
    return model


# --------------------------------------------------------------------------- loading

_MODEL: FileModel | None = None


def model_path() -> Path:
    import os

    data = Path(os.environ.get("RDP_DATA_DIR", Path(__file__).resolve().parents[2] / "data"))
    return data / "models" / "file_model.json"


def load_model() -> FileModel | None:
    """The retrained model in data/models if present, else the bundled one."""
    global _MODEL
    if _MODEL is not None:
        return _MODEL
    for candidate in (model_path(), BUNDLED):
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
            if payload.get("version") == MODEL_VERSION:
                _MODEL = FileModel(trees=payload["trees"], meta=payload.get("meta", {}))
                return _MODEL
        except (OSError, ValueError, KeyError):
            continue
    return None


def save_model(model: FileModel, path: Path | None = None) -> Path:
    global _MODEL
    target = path or model_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(model.to_json(), separators=(",", ":")), encoding="utf-8")
    _MODEL = model
    return target


def score_path(path: Path, structure: Structure | None = None) -> dict[str, Any] | None:
    model = load_model()
    if model is None:
        return None
    row = features_from_path(path, structure)
    return model.predict(row) if row is not None else None


def score_data(name: str, data: bytes, structure: Structure | None = None) -> dict[str, Any] | None:
    model = load_model()
    return model.predict(features_from_data(name, data, structure)) if model is not None else None


if __name__ == "__main__":  # python -m engine.ml.file_model  -> rebuild the bundled model
    trained = train_and_evaluate()
    print(json.dumps(trained.meta, indent=2)[:3000])
    save_model(trained, BUNDLED)
