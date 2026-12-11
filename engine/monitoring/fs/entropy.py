"""Shannon entropy over byte values, on a 0–8 bits-per-byte scale.

High entropy is a property of the byte distribution. It is not a ransomware
verdict: compressed and encrypted benign files are also high-entropy.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from collections import Counter
from pathlib import Path

DEFAULT_CHUNK_SIZE = 65536
# Files at or below this size are measured in full. Larger files use three bounded
# segments (start, middle, end) so the watcher never reads an entire large file.
DEFAULT_EXACT_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_SAMPLE_SEGMENT_BYTES = 256 * 1024


@dataclass(frozen=True)
class EntropyResult:
    """Outcome of measuring a path. `entropy` is None when the file could not be read."""

    entropy: float | None
    byte_count: int
    readable: bool
    error: str | None = None


@dataclass(frozen=True)
class EntropyMeasurement:
    """Shannon entropy of file bytes. `entropy` is None when the file was not measured.

    `mode` is `exact` when every byte was counted, `sampled` when only bounded
    segments were counted, and `unavailable` when no byte distribution exists.
    Zero is a real measurement of an empty or single-valued file, not a placeholder
    for a missing previous version.
    """

    entropy: float | None
    file_size: int | None
    bytes_measured: int
    mode: str
    error: str | None = None
    sample_layout: str | None = None


def shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy of `data` in bits per byte (0.0–8.0).

    An empty buffer has entropy 0.0 (no observed symbols).
    """

    return _entropy_from_counts(_counts_from_bytes(data), len(data))


def file_shannon_entropy(path: Path | str, *, chunk_size: int = DEFAULT_CHUNK_SIZE) -> EntropyResult:
    """Compute entropy by reading `path` in chunks. Never loads the whole file."""

    if chunk_size < 1:
        raise ValueError("chunk_size must be >= 1")

    target = Path(path)
    counts = [0] * 256
    total = 0
    try:
        if not target.is_file():
            return EntropyResult(
                entropy=None,
                byte_count=0,
                readable=False,
                error="not a regular file",
            )
        with target.open("rb") as handle:
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                _count_bytes(chunk, counts)
                total += len(chunk)
    except OSError as exc:
        return EntropyResult(entropy=None, byte_count=0, readable=False, error=str(exc))

    return EntropyResult(entropy=_entropy_from_counts(counts, total), byte_count=total, readable=True)


def _count_bytes(chunk: bytes, counts: list[int]) -> None:
    """Add each byte value's frequency to `counts` (C-speed counting; does not hold the interpreter for long)."""
    for value, n in Counter(chunk).items():
        counts[value] += n


def _consume(handle, counts: list[int], limit: int, chunk_size: int) -> int:
    remaining = limit
    total = 0
    while remaining > 0:
        chunk = handle.read(min(chunk_size, remaining))
        if not chunk:
            break
        _count_bytes(chunk, counts)
        total += len(chunk)
        remaining -= len(chunk)
    return total


def measure_file_entropy(
    path: Path | str,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    max_exact_bytes: int = DEFAULT_EXACT_MAX_BYTES,
    segment_bytes: int = DEFAULT_SAMPLE_SEGMENT_BYTES,
) -> EntropyMeasurement:
    """Measure Shannon entropy without reading more than the documented bound.

    Exact mode reads the whole file in chunks when its size is at most
    `max_exact_bytes`. Larger regular files contribute at most `segment_bytes`
    from the start, the middle, and the end. The result is marked `sampled`.
    Symbolic links are not followed.
    """

    if chunk_size < 1 or max_exact_bytes < 1 or segment_bytes < 1:
        raise ValueError("chunk_size, max_exact_bytes, and segment_bytes must be >= 1")
    target = Path(path)
    try:
        if target.is_symlink():
            return EntropyMeasurement(None, None, 0, "unavailable", "refusing to follow symlink")
        if not target.is_file():
            return EntropyMeasurement(None, None, 0, "unavailable", "not a regular file")
        file_size = target.stat().st_size
    except OSError as exc:
        return EntropyMeasurement(None, None, 0, "unavailable", str(exc))
    if file_size == 0:
        return EntropyMeasurement(0.0, 0, 0, "exact", None, None)
    counts = [0] * 256
    try:
        with target.open("rb") as handle:
            if file_size <= max_exact_bytes:
                measured = _consume(handle, counts, file_size, chunk_size)
                if measured == 0:
                    return EntropyMeasurement(None, file_size, 0, "unavailable", "file had no readable bytes")
                return EntropyMeasurement(
                    _entropy_from_counts(counts, measured),
                    file_size,
                    measured,
                    "exact",
                )
            offsets = (
                0,
                max(0, (file_size // 2) - (segment_bytes // 2)),
                max(0, file_size - segment_bytes),
            )
            measured = 0
            seen: set[int] = set()
            for offset in offsets:
                if offset in seen:
                    continue
                seen.add(offset)
                handle.seek(offset)
                measured += _consume(handle, counts, segment_bytes, chunk_size)
    except OSError as exc:
        return EntropyMeasurement(None, file_size, 0, "unavailable", str(exc))
    if measured <= 0:
        return EntropyMeasurement(None, file_size, 0, "unavailable", "sampled read returned no bytes")
    return EntropyMeasurement(
        _entropy_from_counts(counts, measured),
        file_size,
        measured,
        "sampled",
        sample_layout="start+middle+end",
    )


def _counts_from_bytes(data: bytes) -> list[int]:
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    return counts


def _entropy_from_counts(counts: list[int], total: int) -> float:
    if total <= 0:
        return 0.0
    entropy = 0.0
    inv_total = 1.0 / total
    for count in counts:
        if count == 0:
            continue
        probability = count * inv_total
        entropy -= probability * math.log2(probability)
    # Guard floating-point values slightly outside [0, 8].
    if entropy < 0.0:
        return 0.0
    if entropy > 8.0:
        return 8.0
    return entropy
