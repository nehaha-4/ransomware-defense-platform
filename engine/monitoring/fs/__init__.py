"""Filesystem observation: inotify/watchdog, Shannon entropy, FileEvent publishing."""

from engine.monitoring.fs.entropy import EntropyResult, file_shannon_entropy, shannon_entropy
from engine.monitoring.fs.file_features import ObservedFile, build_file_envelope, observe_path
from engine.monitoring.fs.watcher import FilesystemWatcher

__all__ = [
    "EntropyResult",
    "FilesystemWatcher",
    "ObservedFile",
    "build_file_envelope",
    "file_shannon_entropy",
    "observe_path",
    "shannon_entropy",
]
