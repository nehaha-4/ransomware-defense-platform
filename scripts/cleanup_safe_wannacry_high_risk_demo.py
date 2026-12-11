#!/usr/bin/env python3
"""Delete only marked SAFE_WANNACRY_HIGH_DEMO_* directories under data/watch."""
from __future__ import annotations
import argparse
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WATCH_ROOT = ROOT / "data" / "watch"
PREFIX = "SAFE_WANNACRY_HIGH_DEMO_"
EXPECTED_MARKER = "SAFE_WANNACRY_HIGH_DEMO_CREATED_BY_THIS_SCRIPT"
MARKER_NAME = "_SAFE_DEMO_MARKER.json"

def owned_demo(path: Path) -> bool:
    if not path.is_dir() or not path.name.startswith(PREFIX):
        return False
    marker = path / MARKER_NAME
    if not marker.is_file():
        return False
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return data.get("marker") == EXPECTED_MARKER

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--yes", action="store_true", help="skip confirmation")
    args = ap.parse_args()
    if not WATCH_ROOT.exists():
        print("Nothing to clean.")
        return 0
    targets = sorted(p for p in WATCH_ROOT.iterdir() if owned_demo(p))
    if not targets:
        print("No marked high-risk demo directories found.")
        return 0
    print("Only these marked demo directories will be deleted:")
    for p in targets:
        print(f"  {p}")
    if not args.yes and input("Type DELETE DEMO FILES to continue: ").strip() != "DELETE DEMO FILES":
        print("Cancelled.")
        return 1
    removed = 0
    for p in targets:
        if owned_demo(p):
            try:
                shutil.rmtree(p)
                print(f"Removed: {p}")
                removed += 1
            except OSError as exc:
                print(f"Could not remove {p}: {exc}. Close anything using its files and retry.")
    print(f"Removed {removed} demo directory/directories.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
