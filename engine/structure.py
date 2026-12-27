"""Does the inside of a file still make sense for its type?

Entropy alone cannot tell a scrambled photo from a healthy one, because both look
random. Most file formats, however, carry their own checks: a ZIP or Office file has a
checksum for every part, a PNG for every chunk, a JPEG only allows certain markers, a
7z archive stores a checksum of its index. Encryption breaks these checks even
when only part of the file was scrambled and the name and first bytes were kept.

``check`` answers with one of

* ``ok``        the checks of this format pass (or it is readable text throughout);
* ``truncated`` everything present is healthy but the end is missing (a cut-off download);
* ``broken``    the start is recognisable but parts inside are damaged;
* ``unknown``   there is no check for this format, or the start is not recognisable.

Only bounded amounts are read, nothing is written and no file content is executed.
"""

from __future__ import annotations

import base64
import math
import re
import struct
import zlib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

MAX_READ = 16 * 1024 * 1024  # larger files are checked on their first and last 8 MB
MAX_INFLATE = 24 * 1024 * 1024
WINDOW = 4096
TEXT_BLOCK = 1024  # readable text is so unlike random data that small pieces are enough
RANDOM_WINDOW = 7.9  # 4 KB of encrypted data measures about 7.95 bits/byte, text at most about 6.5

ZIP_EXTENSIONS = {".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".jar", ".apk", ".epub", ".oxps", ".xps"}
PPT_ENCRYPTED = b"\xdf\xc4\xd1\xf3"  # the marker PowerPoint writes into password-protected .ppt files
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


@dataclass(frozen=True)
class Structure:
    kind: str | None  # what the content is, from its first bytes
    state: str  # ok / truncated / broken / unknown
    detail: str = ""
    sample: bytes = b""  # OLE documents only: the directory, which names the parts inside


def _entropy(data: bytes) -> float:
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in Counter(data).values()) if total else 0.0


def looks_random(block: bytes) -> bool:
    """True for encrypted-looking bytes. Short blocks have a lower possible maximum, so the limit follows the length."""
    n = len(block)
    if n < 512:
        return False
    # Expected entropy of n random bytes is about 8 - 255 / (2 n ln 2).
    return _entropy(block) >= 8 - 255 / (2 * n * math.log(2)) - (0.06 if n >= 2048 else 0.12)


def sniff(head: bytes) -> str | None:
    """The real type of the content, from its signature."""
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if head.startswith(OLE):
        return "ole"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if b"%PDF-" in head[:1024]:
        return "pdf"
    if head.startswith(b"\x1f\x8b\x08"):
        return "gzip"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if head.startswith(b"RIFF") and len(head) >= 12:
        return "riff"
    if head[4:8] in (b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip") and int.from_bytes(head[:4], "big") < 1 << 24:
        return "mp4"
    if head.startswith(b"\x1a\x45\xdf\xa3"):
        return "mkv"
    if head.startswith(b"ID3") or (len(head) > 2 and head[0] == 0xFF and head[1] in (0xFB, 0xF3, 0xF2, 0xFA)):
        return "mp3"
    if head.startswith(b"BM") and len(head) >= 26 and head[6:10] == b"\0\0\0\0" and int.from_bytes(head[14:18], "little") in (12, 40, 52, 56, 64, 108, 124):
        return "bmp"
    if head.startswith(b"MZ"):
        return "exe"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"MSCF"):
        return "cab"
    if head.startswith((b"II*\0", b"MM\0*")):
        return "tiff"
    if re.match(rb"AC1\d\d\d", head[:6]):
        return "dwg"
    if head.startswith((b"%!PS", b"\xc5\xd0\xd3\xc6")):
        return "eps"
    if head.startswith(b"SQLite format 3\0"):
        return "sqlite"
    if head.startswith(b"!BDN"):
        return "outlook"
    if head[4:8] == b"PA30" or head.startswith((b"PA30", b"DCN\x01", b"DCM\x01", b"DCS\x01")):
        return "windows-update"  # Windows stores its own updated .dll and .exe files as small compressed differences
    if head[257:262] == b"ustar":
        return "tar"
    return None


# --------------------------------------------------------------------------- one check per format

def _zip(data: bytes, complete: bool) -> tuple[str, str]:
    """Walk the parts from the start; every part has a length and a CRC-32."""
    pos, parts, inflated = 0, 0, 0
    size = len(data)
    while pos + 4 <= size:
        sig = data[pos:pos + 4]
        if sig in (b"PK\x01\x02", b"PK\x05\x06", b"PK\x06\x06", b"PK\x06\x08") or data[pos:pos + 2] != b"PK":
            break
        if sig != b"PK\x03\x04" or pos + 30 > size:
            break
        flags, method = struct.unpack_from("<HH", data, pos + 6)
        crc, csize = struct.unpack_from("<II", data, pos + 14)
        nlen, xlen = struct.unpack_from("<HH", data, pos + 26)
        start = pos + 30 + nlen + xlen
        encrypted = bool(flags & 1)
        streamed = bool(flags & 8) and csize == 0
        if csize == 0xFFFFFFFF or (streamed and (method != 8 or encrypted)):
            # Length not stored here: jump to the next part.
            nxt = data.find(b"PK\x07\x08", start)
            if nxt < 0:
                return ("unknown", "part length not stored") if complete else ("ok", "")
            pos = nxt + 16
            parts += 1
            if data[pos:pos + 2] != b"PK":
                pos = data.find(b"PK\x01\x02", nxt)
                if pos < 0:
                    return "unknown", "part length not stored"
            continue
        if method == 8 and not encrypted:
            engine = zlib.decompressobj(-15)
            check, done, at = 0, 0, start
            limit = size if streamed else min(size, start + csize)
            try:
                while at < limit and not engine.eof and inflated < MAX_INFLATE:
                    piece = data[at:min(at + 262144, limit)]
                    out = engine.decompress(piece)
                    at += len(piece)
                    done += len(out)
                    inflated += len(out)
                    check = zlib.crc32(out, check)
            except zlib.error:
                return "broken", f"part {parts + 1} of the archive cannot be unpacked"
            if inflated >= MAX_INFLATE:
                return "ok", ""
            if not engine.eof:
                return ("truncated", "the last part is cut off") if limit == size and complete else ("ok", "") if limit == size else ("broken", f"part {parts + 1} is damaged")
            end = at - len(engine.unused_data)
            if streamed:
                if data[end:end + 4] == b"PK\x07\x08":
                    stored, end = struct.unpack_from("<I", data, end + 4)[0], end + 16
                    if data[end:end + 2] != b"PK" and data[end + 8:end + 10] == b"PK":
                        end += 8
                else:
                    stored, end = (struct.unpack_from("<I", data, end)[0], end + 12) if end + 12 <= size else (check, end)
                crc = stored
            else:
                end = start + csize
            if check != crc:
                return "broken", f"the checksum of part {parts + 1} is wrong"
        else:
            end = start + csize
            if end > size:
                return ("truncated", "the last part is cut off") if complete else ("ok", "")
            if method == 0 and not encrypted and csize <= MAX_INFLATE and zlib.crc32(data[start:end]) != crc:
                return "broken", f"the checksum of part {parts + 1} is wrong"
        parts += 1
        pos = end
    if data[pos:pos + 2] == b"PK":
        if not complete or b"PK\x05\x06" in data[-66000:]:
            return "ok", ""
        return "truncated", "the index at the end is missing"
    if pos >= size:
        return "truncated", "the index at the end is missing"
    # Some writers leave a gap (signing block, padding) before the index.
    follow = data.find(b"PK\x01\x02", pos)
    if parts and follow >= 0 and b"PK\x05\x06" in data[-66000:] and (follow - pos < 65536 or b"APK Sig Block 42" in data[pos:follow]):
        return "ok", ""
    return ("broken", "the archive is damaged after part %d" % parts) if complete or parts == 0 else ("ok", "")


def _jpeg(data: bytes, complete: bool) -> tuple[str, str]:
    pos, size, scans = 2, len(data), 0
    odd = re.compile(rb"\xff+([^\x00\xff\xd0-\xd7])", re.S)
    while pos + 2 <= size:
        if data[pos] != 0xFF:
            return ("broken", "scrambled data where a photo section should start") if not scans else ("ok", "")
        while pos < size - 1 and data[pos + 1] == 0xFF:
            pos += 1
        marker = data[pos + 1]
        if marker == 0xD9:
            return "ok", ""
        if marker in (0x01, *range(0xD0, 0xD8)):
            pos += 2
            continue
        if not (0xC0 <= marker <= 0xFE) or marker == 0xD8:
            return "broken", "impossible marker in the photo data"
        if pos + 4 > size:
            break
        length = int.from_bytes(data[pos + 2:pos + 4], "big")
        if length < 2:
            return "broken", "impossible section length in the photo"
        pos += 2 + length
        if marker == 0xDA:
            scans += 1
            hit = odd.search(data, pos)
            if not hit:
                return ("truncated", "the end of the photo is missing") if complete else ("ok", "")
            if hit.group(1)[0] not in (0xD9, 0xC4, 0xDA, 0xDB, 0xDD, 0xDC, 0xFE, *range(0xE0, 0xF0)):
                return "broken", "impossible marker in the photo data"
            pos = hit.end() - 2
    return ("truncated", "the end of the photo is missing") if complete else ("ok", "")


def _png(data: bytes, complete: bool) -> tuple[str, str]:
    pos, size = 8, len(data)
    while pos + 12 <= size:
        length = int.from_bytes(data[pos:pos + 4], "big")
        name = data[pos + 4:pos + 8]
        if not name.isalpha():
            return "broken", "scrambled data between the image parts"
        end = pos + 12 + length
        if end > size:
            return ("truncated", "the end of the image is missing") if complete else ("ok", "")
        if zlib.crc32(data[pos + 4:end - 4]) != int.from_bytes(data[end - 4:end], "big"):
            return "broken", f"the checksum of image part {name.decode('ascii', 'replace')} is wrong"
        if name == b"IEND":
            return "ok", ""
        pos = end
    return ("truncated", "the end of the image is missing") if complete else ("ok", "")


def _gif(data: bytes, complete: bool) -> tuple[str, str]:
    size = len(data)
    if size < 13:
        return "truncated", "the end of the image is missing"
    pos = 13 + (3 * 2 ** ((data[10] & 7) + 1) if data[10] & 0x80 else 0)
    cut = ("truncated", "the end of the image is missing") if complete else ("ok", "")
    images = 0
    while pos < size:
        kind = data[pos]
        if kind == 0x3B:
            return "ok", ""
        if kind == 0x21:
            pos += 2
        elif kind == 0x2C:
            if pos + 10 > size:
                return cut
            images += 1
            pos += 11 + (3 * 2 ** ((data[pos + 9] & 7) + 1) if data[pos + 9] & 0x80 else 0)
        elif kind == 0 and images:
            pos += 1
            continue
        else:
            return "broken", "scrambled data between the image parts"
        while pos < size and data[pos]:
            pos += data[pos] + 1
        pos += 1
    return cut


def _ascii85(body: bytes) -> bytes:
    """Page parts written as text (ReportLab and other tools do this). Raises ValueError when it is not valid text."""
    text = b"".join(body.split())
    end = text.find(b"~>")
    text = text[:end] if end >= 0 else text[:len(text) // 5 * 5 - 5]  # cut off by the window: whole groups only
    return base64.a85decode(text)


def _pdf(data: bytes, complete: bool) -> tuple[str, str]:
    encrypted = b"/Encrypt" in data
    good = bad = unpacked = 0
    if not encrypted:
        for hit in re.finditer(rb"/FlateDecode[^\0]{0,200}?>>\s*stream\r?\n", data):
            if b"/ASCII" in hit.group() or b"/DCT" in hit.group() or b"/Crypt" in hit.group():
                continue
            before = re.search(rb"/(\w+)Decode\s*$", data[max(0, hit.start() - 40):hit.start()])  # an earlier filter in the same list
            if before and before.group(1) != b"ASCII85":
                continue
            body = data[hit.end():hit.end() + 131072]
            if len(body) < 64:
                break
            end = body.find(b"endstream")
            if end >= 0:
                body = body[:end]
            try:
                if before:
                    body = _ascii85(body)
                unpacked += len(zlib.decompressobj().decompress(body, 1024 * 1024))
                good += 1
            except (zlib.error, ValueError) as exc:
                # Some PDF writers leave out or shorten the checksum; the text itself unpacked fine, and PDF readers accept it.
                if "incorrect data check" in str(exc):
                    good += 1
                else:
                    bad += 1
            if good + bad >= 400 or unpacked > MAX_INFLATE:
                break
    if bad >= 2 and bad >= 0.03 * (good + bad):
        return "broken", f"{bad} of {good + bad} checked page parts cannot be unpacked"
    if not complete:
        return "ok", ""
    tail = data[-4096:]
    if b"startxref" not in tail and b"%%EOF" not in tail:
        # A cut-off PDF is healthy up to its end; a scrambled one ends in random data without any PDF keywords.
        return ("truncated", "the end of the document is missing") if good and not bad else ("broken", "the index at the end is destroyed")
    found = re.findall(rb"startxref\s+(\d+)", tail)
    if found and looks_random(data[max(0, int(found[-1]) - 1024):int(found[-1]) + 1024]):
        around = data[max(0, int(found[-1]) - 64):int(found[-1]) + 64]
        if b"xref" not in around and not re.search(rb"\d+\s+\d+\s+obj", around):
            return "broken", "the document index points at scrambled data"
    return "ok", ""


def _ole(data: bytes, complete: bool) -> tuple[str, str]:
    """Old Office files (.doc, .xls, .ppt) and password-protected new ones: a small file system with an allocation table."""
    if len(data) < 1536:
        return "truncated", "the document is cut off"
    shift = int.from_bytes(data[30:32], "little")
    if shift not in (9, 12) or data[28:30] != b"\xfe\xff":
        return "broken", "the document header is damaged"
    sector = 1 << shift
    broken = "broken", "the document's internal index is destroyed"
    table: list[int] = []
    for n in struct.unpack_from("<109I", data, 76):
        if n >= 0xFFFFFFFA:
            continue
        block = data[(n + 1) * sector:(n + 2) * sector]
        if len(block) < sector:
            if complete:
                return "truncated", "the document is cut off"
            break
        entries = struct.unpack(f"<{sector // 4}I", block)
        if looks_random(block) or sum(1 for v in entries if 0x3FFFFF < v < 0xFFFFFFFA) > sector // 8:
            return broken
        table.extend(entries)

    def stream(first: int, limit: int) -> bytes:
        out, seen, sector_no = [], 0, first
        while sector_no < len(table) and seen * sector < limit:
            out.append(data[(sector_no + 1) * sector:(sector_no + 2) * sector])
            sector_no = table[sector_no]
            seen += 1
        return b"".join(out)[:limit]

    directory = stream(int.from_bytes(data[48:52], "little"), 1 << 20)
    if len(directory) < 128:
        return "unknown", ""
    if directory[66] != 5:
        return broken
    parts: dict[str, tuple[int, int]] = {}
    for at in range(0, len(directory) - 127, 128):
        length = int.from_bytes(directory[at + 64:at + 66], "little")
        if directory[at + 66] not in (0, 1, 2, 3, 4, 5) or length > 64:
            return broken
        if directory[at + 66] == 2:
            name = directory[at:at + max(0, length - 2)].decode("utf-16-le", "replace")
            parts[name] = struct.unpack_from("<II", directory, at + 116)
    for name, check in (("Workbook", _biff), ("Book", _biff), ("WordDocument", _word), ("PowerPoint Document", _slides)):
        if name in parts and parts[name][1] >= 4096:  # smaller parts are stored elsewhere
            body = stream(parts[name][0], min(parts[name][1], MAX_READ))
            problem = check(body, "EncryptedSummary" in parts or PPT_ENCRYPTED in data, len(body) == parts[name][1])
            if problem:
                return "broken", problem
    return "ok", ""


def _biff(body: bytes, _protected: bool, _whole: bool) -> str | None:
    """An .xls workbook is one long chain of records: type, length, content."""
    pos = 0
    while pos + 4 <= len(body):
        kind, length = struct.unpack_from("<HH", body, pos)
        if kind == 0 and length == 0:
            return None if not any(body[pos:pos + 64]) else "the chain of sheet records is broken"
        if length > 8228 or kind > 0x10FF:
            return "the chain of sheet records is broken"
        pos += 4 + length
    return None


def _word(body: bytes, _protected: bool, _whole: bool) -> str | None:
    if len(body) > 12 and body[11] & 1:  # password-protected: the text is meant to look random
        return None
    end = int.from_bytes(body[28:32], "little")  # end of the text area
    blocks = [i for i in range(0, min(len(body), end) - WINDOW + 1, WINDOW) if looks_random(body[i:i + WINDOW])]
    return f"{len(blocks)} blocks of the document text are random data" if blocks else None


def _slides(body: bytes, protected: bool, _whole: bool) -> str | None:
    """A .ppt file is a chain of records as well: version, type, length, content."""
    if protected:
        return None
    pos = 0
    while pos + 8 <= len(body):
        _version, kind, length = struct.unpack_from("<HHI", body, pos)
        if kind == 0 and length == 0:
            return None if not any(body[pos:pos + 64]) else "the chain of slide records is broken"
        if not 0x03E8 <= kind <= 0x3000 and not 0xF000 <= kind <= 0xF1FF:
            return "the chain of slide records is broken"
        # Slides are containers; look one level inside instead of jumping over them.
        pos += 8 if _version & 15 == 15 else 8 + length
    return None


_MP3_RATES = {1: (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320), 2: (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160)}


def _mp3_frame(data: bytes, at: int) -> int:
    """Length of the Layer III frame at this position, 0 if there is none."""
    if at + 4 > len(data) or data[at] != 0xFF or data[at + 1] & 0xE6 != 0xE2:
        return 0
    version, rate, speed = data[at + 1] >> 3 & 3, data[at + 2] >> 4, data[at + 2] >> 2 & 3
    if version == 1 or rate in (0, 15) or speed == 3:
        return 0
    hertz = (44100, 48000, 32000)[speed] // {3: 1, 2: 2, 0: 4}[version]
    return (144 if version == 3 else 72) * _MP3_RATES[1 if version == 3 else 2][rate] * 1000 // hertz + (data[at + 2] >> 1 & 1)


def _mp3(data: bytes, _complete: bool) -> tuple[str, str]:
    """Music is a chain of short frames; scrambled stretches break the chain again and again."""
    pos = 0
    if data.startswith(b"ID3") and len(data) > 10:
        pos = 10 + ((data[6] & 127) << 21 | (data[7] & 127) << 14 | (data[8] & 127) << 7 | data[9] & 127)
    frames = gaps = 0
    while pos < len(data):
        length = _mp3_frame(data, pos)
        if length:
            frames += 1
            pos += length
            continue
        nxt = data.find(b"\xff", pos + 1)
        while nxt >= 0:
            step = _mp3_frame(data, nxt)
            if step and _mp3_frame(data, nxt + step):
                break
            nxt = data.find(b"\xff", nxt + 1)
        if nxt < 0:
            break
        if frames and nxt - pos > 1500 and looks_random(data[pos:pos + 1024]):
            gaps += 1
        pos = nxt
    if frames < 20:
        return "unknown", ""
    return ("broken", f"the music data is interrupted by scrambled stretches in {gaps} places") if gaps >= 2 else ("ok", "")


def _gzip(data: bytes, complete: bool) -> tuple[str, str]:
    engine = zlib.decompressobj(31)
    done = at = 0
    try:
        while at < len(data) and not engine.eof and done < MAX_INFLATE:
            done += len(engine.decompress(data[at:at + 262144]))
            at += 262144
    except zlib.error:
        return "broken", "the archive cannot be unpacked"
    return ("ok", "") if engine.eof or done >= MAX_INFLATE or not complete else ("truncated", "the end of the archive is missing")


def _seven(data: bytes, size: int, tail: bytes) -> tuple[str, str]:
    if len(data) < 32 or zlib.crc32(data[12:32]) != int.from_bytes(data[8:12], "little"):
        return "broken", "the archive header is damaged"
    offset, length, crc = struct.unpack_from("<QQI", data, 12)
    start = 32 + offset
    if start + length > size:
        return "truncated", "the end of the archive is missing"
    if length > len(tail) or start < size - len(tail):
        return "unknown", ""
    index = tail[len(tail) - (size - start):][:length]
    return ("ok", "") if zlib.crc32(index) == crc else ("broken", "the archive index is damaged")


def _text(data: bytes) -> tuple[str, str]:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "unknown", ""
    damaged = [i for i in range(0, max(1, len(data) - 1023), TEXT_BLOCK) if looks_random(data[i:i + TEXT_BLOCK])]
    if damaged:
        blocks = math.ceil(len(data) / TEXT_BLOCK)
        return "broken", f"{len(damaged)} of {blocks} blocks of this text file are random data"
    return "ok", ""


def check_bytes(data: bytes, *, text: bool = False, size: int | None = None, tail: bytes = b"") -> Structure:
    """Check content held in memory. ``data`` is the start of the file, ``size`` its full length and ``tail`` its end."""
    size = len(data) if size is None else size
    complete = size == len(data)
    if not data:
        return Structure(None, "unknown")
    kind = sniff(data[:4096])
    checks = {"zip": _zip, "jpeg": _jpeg, "png": _png, "gif": _gif, "pdf": _pdf, "ole": _ole, "gzip": _gzip, "mp3": _mp3}
    try:
        if kind in checks:
            state, detail = checks[kind](data, complete)
            if kind == "ole":
                at = (int.from_bytes(data[48:52], "little") + 1) << min(12, int.from_bytes(data[30:32], "little"))
                return Structure(kind, state, detail, data[at:at + 4096])
            return Structure(kind, state, detail)
        if kind == "7z":
            return Structure(kind, *_seven(data, size, tail or data))
        if kind is None and text:
            state, detail = _text(data)
            if state == "ok" and tail and not complete:
                state, detail = _text(tail)
            return Structure("text", state, detail) if state != "broken" or not looks_random(data[:WINDOW]) else Structure(None, "unknown")
    except (struct.error, IndexError, ValueError):
        return Structure(kind, "unknown")
    return Structure(kind, "unknown")


def check_path(path: Path, *, text: bool = False) -> Structure:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size <= MAX_READ:
                return check_bytes(handle.read(), text=text)
            data = handle.read(MAX_READ // 2)
            handle.seek(size - MAX_READ // 2)
            return check_bytes(data, text=text, size=size, tail=handle.read())
    except OSError:
        return Structure(None, "unknown")


def scrambled_since(before: Path, after: Path) -> tuple[int, int]:
    """(blocks overwritten with random data, all blocks) between two versions of the same length, (0, blocks) otherwise.

    Ordinary programs rewrite a file with a new length or change readable parts. Replacing blocks in the middle with
    random-looking data while everything around them stays the same is what partial encryption does."""
    size = after.stat().st_size
    total = math.ceil(size / WINDOW)
    if size != before.stat().st_size or size < 3 * WINDOW:
        return 0, total
    changed = scrambled = 0
    with before.open("rb") as old, after.open("rb") as new:
        while True:
            a, b = old.read(1 << 20), new.read(1 << 20)
            if not b:
                break
            if a == b:
                continue
            for at in range(0, len(b), WINDOW):
                block = b[at:at + WINDOW]
                if block != a[at:at + WINDOW]:
                    changed += 1
                    scrambled += len(block) < 512 or looks_random(block)
            if changed > 64 and scrambled < changed * 0.9:
                break
    return (scrambled, total) if changed >= 2 and scrambled >= changed * 0.9 else (0, total)
