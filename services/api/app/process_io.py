"""How much every process has written so far, in one quick question to the operating system.

Asking Windows about 300 programs one by one takes a second or two, which is far too long while files are being
scrambled. ``NtQuerySystemInformation`` (the call Task Manager uses) returns all of them in a few milliseconds.
Everywhere else, and if that call ever fails, psutil is used.
"""

from __future__ import annotations

import logging
import os
import struct
from typing import NamedTuple

import psutil

logger = logging.getLogger("rdp.live")

SYSTEM_PROCESS_INFORMATION = 5
BUFFER_TOO_SMALL = 0xC0000004
FILETIME_EPOCH = 11644473600
_state = {"quick": os.name == "nt" and struct.calcsize("P") == 8}


class ProcessIO(NamedTuple):
    pid: int
    created: float
    name: str | None  # None: not known yet, ask psutil when it is needed
    written: int


def parse_windows(buffer, address: int, size: int) -> list[ProcessIO]:
    """Read the SYSTEM_PROCESS_INFORMATION records (64-bit layout). ``address`` is where the buffer lies in memory."""
    rows, at = [], 0
    while at + 256 <= size:
        following, = struct.unpack_from("<I", buffer, at)
        created, = struct.unpack_from("<q", buffer, at + 32)
        length, text = struct.unpack_from("<H6xQ", buffer, at + 56)
        pid, = struct.unpack_from("<Q", buffer, at + 80)
        written, = struct.unpack_from("<q", buffer, at + 240)
        start = text - address
        name = bytes(buffer[start:start + length]).decode("utf-16-le", "replace") if length and 0 <= start <= size - length else None
        if pid:
            rows.append(ProcessIO(pid, created / 1e7 - FILETIME_EPOCH if created else 0.0, name or ("System" if pid == 4 else None), written))
        if not following:
            break
        at += following
    return rows


def _windows() -> list[ProcessIO]:
    import ctypes

    query = ctypes.WinDLL("ntdll").NtQuerySystemInformation
    query.argtypes = [ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
    query.restype = ctypes.c_ulong
    size = 1 << 20
    for _ in range(6):
        buffer = ctypes.create_string_buffer(size)
        needed = ctypes.c_ulong(0)
        status = query(SYSTEM_PROCESS_INFORMATION, buffer, size, ctypes.byref(needed))
        if status == 0:
            return parse_windows(memoryview(buffer).cast("B"), ctypes.addressof(buffer), needed.value or size)
        if status != BUFFER_TOO_SMALL:
            raise OSError(f"NtQuerySystemInformation answered {status:#x}")
        size = max(size * 2, needed.value + (1 << 16))
    raise OSError("the process list keeps growing")


def _check(rows: list[ProcessIO]) -> None:
    """Compare the entry about ourselves with psutil before trusting the layout."""
    me = psutil.Process()
    mine = next((row for row in rows if row.pid == me.pid), None)
    if mine is None or abs(mine.created - me.create_time()) > 1 or (mine.name or "").lower() != me.name().lower() \
            or not 0 <= mine.written <= me.io_counters().write_bytes:
        raise OSError(f"unexpected process record: {mine}")


def snapshot() -> list[ProcessIO]:
    if _state["quick"]:
        try:
            rows = _windows()
            if "checked" not in _state:
                _check(rows)
                _state["checked"] = True
            return rows
        except Exception as exc:
            _state["quick"] = False
            logger.warning("quick process list is not available, using the slower one: %s", exc)
    rows = []
    for proc in psutil.process_iter():
        try:
            io = proc.io_counters()  # type: ignore[attr-defined]
            # Linux: write_chars counts writes immediately (write_bytes waits for the disk). Windows: write_bytes.
            rows.append(ProcessIO(proc.pid, proc.create_time(), None, int(getattr(io, "write_chars", None) or io.write_bytes)))
        except (psutil.Error, AttributeError, OSError):
            try:
                rows.append(ProcessIO(proc.pid, proc.create_time(), None, -1))  # may not be read, but is still a new program
            except (psutil.Error, OSError):
                continue
    return rows
