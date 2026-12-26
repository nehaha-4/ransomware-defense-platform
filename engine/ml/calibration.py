"""Turns the 0-100 risk index into an estimated probability that a file is ransomware.

The risk score is an evidence index: points added up, not a chance. This module
adds a second number next to it, "how often was a file with this score really
ransomware?", measured on test files:

* fit:   6,000 generated files (5 seeds) and the real training files;
* check: 3,000 other generated files (5 further seeds) and the real files kept aside,
  including those encrypted by ransomware families that are in no training file.

Half of the generated files are ransomware-style. Of the normal half, 15 % are "awkward"
normal files that a scanner can mistake for an attack (see `awkward_normal`: a
photo saved with the wrong extension, a password-protected document, a file the
user encrypted, an article about ransomware, ...). Without them every score from
20 up would read 99.9 %, because the ordinary generated files never score above
5. The 15 % share is an assumption, and the probabilities depend on it.

Method: isotonic regression (pool-adjacent-violators), which only assumes that a
higher score never means a lower probability, with a small prior so that no
score is ever reported as exactly 0 or 100 %.

What the number is NOT: it does not come from attacks on a running PC, and ransomware is far
rarer on a normal PC than in these test files. Read it as "on our test files". The risk score, the verdicts and the automatic decisions do not use
it. Decoy, process and network alerts have no probability, because the test files
contain no such events.

    python -m engine.ml.calibration      # rebuild engine/ml/risk_calibration.json
"""

from __future__ import annotations

import gzip
import json
import os
import random
import time
from bisect import bisect_left
from pathlib import Path
from typing import Any, Iterable

VERSION = "risk-cal-2"
BUNDLED = Path(__file__).with_name("risk_calibration.json")
FIT_SEEDS = (4001, 4002, 4003, 4004, 4005)
CHECK_SEEDS = (5001, 5002, 5003, 5004, 5005)
FIT_FILES_PER_SEED = 1200
CHECK_FILES_PER_SEED = 600
AWKWARD_SHARE = 0.15  # share of the normal files that look unusual (assumption, see the module text)
NOTE = "Measured on real and generated test files (about half of them encrypted), not during live attacks."

Pair = tuple[int, int]  # (risk 0-100, 1 = ransomware)


# --------------------------------------------------------------------------- fit

def fit(pairs: Iterable[Pair]) -> list[list[float]]:
    """Isotonic regression. Returns [[risk, probability], ...] with rising risk and never-falling probability."""
    by_risk: dict[int, list[int]] = {}
    for risk, label in pairs:
        by_risk.setdefault(int(risk), []).append(int(label))
    # One block per group of scores: [positives, files, scores in the block].
    blocks: list[list[Any]] = []
    for risk in sorted(by_risk):
        labels = by_risk[risk]
        blocks.append([sum(labels), len(labels), [risk]])
        while len(blocks) > 1 and blocks[-2][0] / blocks[-2][1] >= blocks[-1][0] / blocks[-1][1]:
            positives, count, scores = blocks.pop()
            blocks[-1][0] += positives
            blocks[-1][1] += count
            blocks[-1][2] += scores
    # (positives + 1) / (files + 2) keeps small groups from claiming certainty; the running maximum keeps it rising.
    points: list[list[float]] = []
    top = 0.0
    for positives, count, scores in blocks:
        top = max(top, (positives + 1) / (count + 2))
        points.extend([score, round(top, 4)] for score in scores)
    return points


def interpolate(points: list[list[float]], risk: float) -> float:
    """Straight line between measured scores; flat outside them."""
    xs = [p[0] for p in points]
    index = bisect_left(xs, risk)
    if index == 0:
        return points[0][1]
    if index == len(points):
        return points[-1][1]
    (x0, y0), (x1, y1) = points[index - 1], points[index]
    return y0 + (y1 - y0) * (risk - x0) / (x1 - x0)


# --------------------------------------------------------------------------- measure

def brier(pairs: list[tuple[float, int]]) -> float:
    """Mean squared error of a probability (0 is perfect, 0.25 is a coin toss)."""
    return sum((p - y) ** 2 for p, y in pairs) / len(pairs)


def expected_calibration_error(pairs: list[tuple[float, int]], bins: int = 10) -> float:
    """Average gap between the stated probability and the real share of ransomware, over equal-width bins."""
    groups: dict[int, list[tuple[float, int]]] = {}
    for p, y in pairs:
        groups.setdefault(min(bins - 1, int(p * bins)), []).append((p, y))
    return sum(abs(sum(p for p, _ in g) - sum(y for _, y in g)) for g in groups.values()) / len(pairs)


def evaluate(points: list[list[float]], pairs: list[Pair]) -> dict[str, Any]:
    raw = [(risk / 100, label) for risk, label in pairs]
    calibrated = [(interpolate(points, risk), label) for risk, label in pairs]
    table: dict[int, list[int]] = {}
    for risk, label in pairs:
        table.setdefault(risk, []).append(label)
    return {
        "files": len(pairs), "ransomware": sum(label for _, label in pairs),
        "brier_score_as_probability": round(brier(raw), 4), "brier_calibrated": round(brier(calibrated), 4),
        "ece_score_as_probability": round(expected_calibration_error(raw), 4), "ece_calibrated": round(expected_calibration_error(calibrated), 4),
        "by_score": [{"risk": risk, "files": len(labels), "share_ransomware": round(sum(labels) / len(labels), 4),
                      "probability": round(interpolate(points, risk), 4)} for risk, labels in sorted(table.items())],
    }


def awkward_normal(rng: random.Random) -> tuple[str, bytes, str]:
    """A harmless file that has something in common with an attack: (name, content, kind)."""
    from engine.ml.file_model import _jpeg, _office, _password_office, _text

    n = rng.randint(4000, 60000)
    kind = rng.choice(["wrong_extension", "password_document", "unknown_binary", "user_encrypted", "article", "recovery_guide", "utf16_text", "cut_download"])
    if kind == "wrong_extension":
        return "holiday.png", _jpeg(rng, n), "JPEG photo saved as .png"
    if kind == "password_document":  # Office stores these in an OLE container instead of a ZIP
        return "salary.docx", _password_office(rng, n), "password-protected Office document"
    if kind == "unknown_binary":
        return rng.choice(["game_save.dat", "phone.bak", "firmware.bin"]), gzip.compress(rng.randbytes(n)), "compressed data, unknown type"
    if kind == "user_encrypted":
        return rng.choice(["backup.zip.enc", "diary.txt.gpg", "keys.kdbx"]), rng.randbytes(n), "file the user encrypted"
    if kind == "article":
        text = _text(rng, n // 2) + "\nRansomware groups ask for bitcoin and tell victims to install the Tor Browser. Never pay the ransom.\n" + _text(rng, n // 2)
        return "security_lecture.txt", text.encode(), "article about ransomware"
    if kind == "recovery_guide":
        return "how_to_recover_files.txt", _text(rng, n).encode(), "guide to recovering files"
    if kind == "utf16_text":
        return "export.csv", _text(rng, n).encode("utf-16"), "UTF-16 text"
    data = _office(rng, "docx", n)
    return "report.docx", data[: max(600, len(data) * 2 // 3)], "incomplete download"


def generated_files(seed: int, count: int) -> list[tuple[str, bytes, int, str]]:
    from engine.ml.file_model import generate_samples

    rng = random.Random(seed + 700_000)
    out = []
    for name, data, label, kind in generate_samples(count, seed):
        if label == 0 and rng.random() < AWKWARD_SHARE:
            name, data, kind = awkward_normal(rng)
        out.append((name, data, label, kind))
    return out


def generated_pairs(seed: int, count: int) -> list[Pair]:
    from engine.scanner import scan_bytes

    return [(scan_bytes(name, data).risk, label) for name, data, label, _kind in generated_files(seed, count)]


def real_pairs(split: str) -> list[Pair]:
    """Risk scores of the real files behind engine/ml/real_file_rows.json.gz."""
    from engine.ml.file_model import load_model, load_real_rows
    from engine.scanner import ml_points

    model = load_model()
    pairs = []
    for row in load_real_rows():
        if row["split"] == split and not row["kind"].startswith("partly"):  # our own hard cases would distort the shares
            extra = ml_points(row["rules"], model.probability(row["x"])) if model else 0
            pairs.append((min(100, row["rules"] + extra), row["y"]))
    return pairs


def build(fit_seeds=FIT_SEEDS, check_seeds=CHECK_SEEDS, *, fit_files: int = FIT_FILES_PER_SEED,
          check_files: int = CHECK_FILES_PER_SEED, mapper=map) -> dict[str, Any]:
    fitted = [pair for chunk in mapper(generated_pairs, fit_seeds, [fit_files] * len(fit_seeds)) for pair in chunk]
    checked = [pair for chunk in mapper(generated_pairs, check_seeds, [check_files] * len(check_seeds)) for pair in chunk]
    real_fit, real_check = real_pairs("train"), real_pairs("test")
    fitted += real_fit
    checked += real_check
    points = fit(fitted)
    return {"version": VERSION, "method": "isotonic regression", "built_at": time.time(), "note": NOTE,
            "awkward_share": AWKWARD_SHARE,
            "fit": {"files": len(fitted), "real_files": len(real_fit), "seeds": list(fit_seeds)}, "points": points,
            "check": {"real_files": len(real_check), "seeds": list(check_seeds), **evaluate(points, checked)}}


# --------------------------------------------------------------------------- use

_TABLE: dict[str, Any] | None = None


def local_path() -> Path:
    data = Path(os.environ.get("RDP_DATA_DIR", Path(__file__).resolve().parents[2] / "data"))
    return data / "models" / "risk_calibration.json"


def load() -> dict[str, Any] | None:
    """The table rebuilt on this PC (after retraining the model) if present, else the bundled one."""
    global _TABLE
    if _TABLE is None:
        for candidate in (local_path(), BUNDLED):
            try:
                table = json.loads(candidate.read_text(encoding="utf-8"))
                if table.get("version") == VERSION and table.get("points"):
                    _TABLE = table
                    break
            except (OSError, ValueError, AttributeError):
                continue
    return _TABLE


def save(table: dict[str, Any], path: Path | None = None) -> Path:
    global _TABLE
    target = path or local_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(table, indent=1), encoding="utf-8")
    _TABLE = table
    return target


def probability_for(risk: float | None) -> float | None:
    """Estimated probability (0-1) that a file with this risk score is ransomware, or None if unavailable."""
    table = load()
    if table is None or risk is None:
        return None
    return round(interpolate(table["points"], float(risk)), 4)


if __name__ == "__main__":
    from concurrent.futures import ProcessPoolExecutor

    with ProcessPoolExecutor() as pool:
        result = build(mapper=pool.map)
    save(result, BUNDLED)
    print(json.dumps({k: v for k, v in result.items() if k != "points"}, indent=1))
    print(result["points"])
