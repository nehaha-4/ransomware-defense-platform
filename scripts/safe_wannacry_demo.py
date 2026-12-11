#!/usr/bin/env python3
"""Safe filesystem behaviour demo. Writes/renames demo files only under data/watch."""
from __future__ import annotations
import json, os, time, uuid
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
WATCH_ROOT = PROJECT_ROOT / "data" / "watch"
PREFIX = "SAFE_WANNACRY_DEMO_"
FILE_COUNT = 12
BYTES_PER_FILE = 256 * 1024
PAUSE_SECONDS = 0.12

def main() -> int:
    WATCH_ROOT.mkdir(parents=True, exist_ok=True)
    run_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    demo_dir = WATCH_ROOT / f"{PREFIX}{run_id}"
    demo_dir.mkdir(parents=False, exist_ok=False)
    marker = {
        "marker": "SAFE_WANNACRY_DEMO_CREATED_BY_THIS_SCRIPT",
        "run_id": run_id,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "file_count": FILE_COUNT,
        "bytes_per_file": BYTES_PER_FILE,
        "note": "Harmless random bytes; no encryption or real ransomware behavior."
    }
    (demo_dir / "_SAFE_DEMO_MARKER.json").write_text(json.dumps(marker, indent=2), encoding="utf-8")
    created, renamed = [], []
    print(f"Demo directory: {demo_dir}")
    print("Creating harmless files and renaming only those files...")
    try:
        for i in range(FILE_COUNT):
            path = demo_dir / f"document_{i:02d}.demo"
            with path.open("xb") as f:  # exclusive creation; never overwrite
                f.write(os.urandom(BYTES_PER_FILE))
                f.flush()
                os.fsync(f.fileno())
            created.append(path.name)
            time.sleep(PAUSE_SECONDS)
        for name in created:
            old_path = demo_dir / name
            new_path = demo_dir / (name + ".wannacry-demo")
            if new_path.exists():
                raise FileExistsError(f"Refusing to overwrite: {new_path}")
            old_path.rename(new_path)
            renamed.append({"from": old_path.name, "to": new_path.name})
            time.sleep(PAUSE_SECONDS)
        report = {
            "test_type": "SAFE FILESYSTEM BEHAVIOUR DEMO — NOT WANNACRY",
            "run_id": run_id, "directory": str(demo_dir),
            "files_created": len(created), "files_renamed": len(renamed),
            "bytes_written": FILE_COUNT * BYTES_PER_FILE,
            "network_activity": "none", "encryption": "none",
            "existing_files_touched": False,
            "cleanup": "Run scripts/cleanup_safe_wannacry_demo.py when finished.",
            "renames": renamed
        }
        (demo_dir / "_SAFE_DEMO_REPORT.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        print("\nA risk score of 100 is NOT guaranteed. This creates real filesystem events only.")
        print("Keep the filesystem monitor running and enabled for data/watch.")
        return 0
    except Exception:
        print(f"Demo stopped. Any files remain inside this marked directory: {demo_dir}")
        print("Use cleanup_safe_wannacry_demo.py to remove it.")
        raise

if __name__ == "__main__":
    raise SystemExit(main())
