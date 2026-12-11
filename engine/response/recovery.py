"""Recovery copies. Original files are not deleted or overwritten unless restore is confirmed."""

from __future__ import annotations

import hashlib
import shutil
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from engine.response.safeguards import validate_quarantine_source
from rdp_common.settings import ResponseConfig

PROTECTION_PENDING = "PROTECTION_PENDING"
PROTECTED = "PROTECTED"
RECOVERY_COPY_AVAILABLE = "RECOVERY_COPY_AVAILABLE"
INTEGRITY_VERIFIED = "INTEGRITY_VERIFIED"
RESTORE_PENDING = "RESTORE_PENDING"
RESTORED = "RESTORED"
ACTION_FAILED = "ACTION_FAILED"


@dataclass
class FileProtectionResult:
    path: str
    file_state: str | None
    states_reached: list[str] = field(default_factory=list)
    recovery_copy: str | None = None
    source_sha256: str | None = None
    copy_sha256: str | None = None
    integrity: str = "not_checked"
    restored: bool = False
    error: str | None = None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _destination(source: Path, destination_dir: Path) -> Path:
    destination_dir.mkdir(parents=True, exist_ok=True)
    candidate = destination_dir / f"{source.stem}-{uuid.uuid4().hex[:12]}{source.suffix}"
    if candidate.exists():
        candidate = destination_dir / f"{source.stem}-{uuid.uuid4().hex}{source.suffix}"
    return candidate


def protect_file(path: str, destination_dir: Path, config: ResponseConfig) -> FileProtectionResult:
    """Copy one regular file and compare hashes. The source is left in place."""

    source = Path(path)
    refusal = validate_quarantine_source(source, config)
    if refusal:
        return FileProtectionResult(path, ACTION_FAILED, [ACTION_FAILED], error=refusal, integrity="not_checked")
    size = source.stat().st_size
    if size > config.max_recovery_bytes:
        return FileProtectionResult(
            path,
            ACTION_FAILED,
            [ACTION_FAILED],
            error=f"file is larger than max_recovery_bytes ({config.max_recovery_bytes})",
            integrity="not_checked",
        )
    states = [PROTECTION_PENDING]
    try:
        source_hash = sha256_file(source)
        destination = _destination(source, destination_dir)
        shutil.copy2(source, destination)
    except OSError as exc:
        return FileProtectionResult(path, ACTION_FAILED, [ACTION_FAILED], error=f"recovery copy failed: {exc}")
    states.append(RECOVERY_COPY_AVAILABLE)
    try:
        copy_hash = sha256_file(destination)
    except OSError as exc:
        return FileProtectionResult(
            path,
            ACTION_FAILED,
            states + [ACTION_FAILED],
            recovery_copy=str(destination),
            source_sha256=source_hash,
            error=f"could not hash recovery copy: {exc}",
            integrity="hash_failed",
        )
    if copy_hash != source_hash:
        return FileProtectionResult(
            path,
            ACTION_FAILED,
            states + [ACTION_FAILED],
            recovery_copy=str(destination),
            source_sha256=source_hash,
            copy_sha256=copy_hash,
            integrity="mismatch",
            error="recovery copy hash does not match the source hash",
        )
    states.append(INTEGRITY_VERIFIED)
    if source.exists() and source.is_file():
        states.append(PROTECTED)
    return FileProtectionResult(
        path,
        states[-1],
        states,
        recovery_copy=str(destination),
        source_sha256=source_hash,
        copy_sha256=copy_hash,
        integrity="verified",
    )


def restore_file(
    *,
    source_path: str,
    recovery_copy: str,
    expected_copy_sha256: str,
    confirm: bool,
    replace_existing: bool,
) -> FileProtectionResult:
    """Restore only after confirmation and a hash check. Existing files are not replaced by default."""

    if confirm is not True:
        return FileProtectionResult(
            source_path,
            RESTORE_PENDING,
            [RESTORE_PENDING],
            recovery_copy=recovery_copy,
            error="restore requires confirm=true",
            integrity="not_checked",
        )
    copy = Path(recovery_copy)
    destination = Path(source_path)
    if not copy.is_file():
        return FileProtectionResult(
            source_path,
            ACTION_FAILED,
            [ACTION_FAILED],
            recovery_copy=recovery_copy,
            error="recovery copy is not a regular file",
            integrity="missing",
        )
    try:
        actual = sha256_file(copy)
    except OSError as exc:
        return FileProtectionResult(
            source_path,
            ACTION_FAILED,
            [ACTION_FAILED],
            recovery_copy=recovery_copy,
            error=f"could not hash recovery copy: {exc}",
            integrity="hash_failed",
        )
    if actual != expected_copy_sha256:
        return FileProtectionResult(
            source_path,
            ACTION_FAILED,
            [ACTION_FAILED],
            recovery_copy=recovery_copy,
            copy_sha256=actual,
            error="recovery copy hash does not match the recorded hash",
            integrity="mismatch",
        )
    if destination.exists() and not replace_existing:
        return FileProtectionResult(
            source_path,
            RESTORE_PENDING,
            [RECOVERY_COPY_AVAILABLE, INTEGRITY_VERIFIED, RESTORE_PENDING],
            recovery_copy=recovery_copy,
            copy_sha256=actual,
            integrity="verified",
            error="original file still exists; replace_existing was not confirmed",
        )
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(copy, destination)
        restored_hash = sha256_file(destination)
    except OSError as exc:
        return FileProtectionResult(
            source_path,
            ACTION_FAILED,
            [ACTION_FAILED],
            recovery_copy=recovery_copy,
            copy_sha256=actual,
            error=f"restore copy failed: {exc}",
            integrity="verified",
        )
    if restored_hash != expected_copy_sha256:
        return FileProtectionResult(
            source_path,
            ACTION_FAILED,
            [ACTION_FAILED],
            recovery_copy=recovery_copy,
            source_sha256=restored_hash,
            copy_sha256=actual,
            error="restored file hash does not match the recovery copy",
            integrity="mismatch",
        )
    return FileProtectionResult(
        source_path,
        RESTORED,
        [RECOVERY_COPY_AVAILABLE, INTEGRITY_VERIFIED, RESTORED],
        recovery_copy=recovery_copy,
        source_sha256=restored_hash,
        copy_sha256=actual,
        integrity="verified",
        restored=True,
    )
