#!/usr/bin/env python3
"""Delete only marked SAFE_WANNACRY_DEMO_ directories under data/watch."""
from __future__ import annotations
import argparse, json, shutil
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
WATCH_ROOT = PROJECT_ROOT / "data" / "watch"
PREFIX = "SAFE_WANNACRY_DEMO_"
MARKER_NAME = "_SAFE_DEMO_MARKER.json"
EXPECTED_MARKER = "SAFE_WANNACRY_DEMO_CREATED_BY_THIS_SCRIPT"

def is_our_demo_dir(path: Path) -> bool:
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--yes", action="store_true", help="skip confirmation")
    args = parser.parse_args()
    if not WATCH_ROOT.exists():
        print(f"Nothing to clean: {WATCH_ROOT} does not exist.")
        return 0
    candidates = sorted(p for p in WATCH_ROOT.iterdir()
                        if p.name.startswith(PREFIX) and is_our_demo_dir(p))
    if not candidates:
        print("No marked demo directories found. Nothing deleted.")
        return 0
    print("Marked demo directories to delete:")
    for path in candidates:
        print(f"  {path}")
    if not args.yes and input("Type DELETE DEMO FILES to continue: ").strip() != "DELETE DEMO FILES":
        print("Cancelled. Nothing deleted.")
        return 1
    removed = 0
    for path in candidates:
        if not is_our_demo_dir(path):
            print(f"Skipped (marker check failed): {path}")
            continue
        shutil.rmtree(path)
        print(f"Removed: {path}")
        removed += 1
    print(f"Cleanup complete. Marked demo directories removed: {removed}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
