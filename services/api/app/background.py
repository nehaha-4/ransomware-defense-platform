"""Keep protection running without a window, and start it when the user signs in.

``start.bat`` launches a small supervisor (``run.py --supervise``) with pythonw.exe, which has no
window that could be closed by accident. The supervisor starts the platform, starts it again if it
ever stops unexpectedly, and ends when ``stop.bat`` leaves a stop request in the data folder.

Starting with Windows uses the current user's own "Run" list (HKEY_CURRENT_USER), the same list that
Task Manager shows under "Startup apps". It needs no administrator rights, is only written when an
administrator of the platform switches it on, and is removed when they switch it off.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_NAME = "RansomwareDefensePlatform"
DETACHED = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
RESTART_DELAYS = (1, 2, 5, 15, 30)


def data_dir() -> Path:
    return Path(os.environ.get("RDP_DATA_DIR", ROOT / "data"))


def stop_file() -> Path:
    return data_dir() / "stop.request"


def windowless_python() -> str:
    """pythonw.exe next to the running python.exe (Windows); the same interpreter elsewhere."""
    if os.name == "nt":
        candidate = Path(sys.executable).with_name("pythonw.exe")
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def supervise_command(port: int) -> list[str]:
    return [windowless_python(), str(ROOT / "run.py"), "--supervise", "--port", str(port)]


def launch(port: int) -> None:
    """Start the supervisor detached from this window."""
    stop_file().unlink(missing_ok=True)
    options: dict = {"cwd": str(ROOT), "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "close_fds": True}
    if os.name != "nt":
        subprocess.Popen(supervise_command(port), start_new_session=True, **options)
        return
    try:
        subprocess.Popen(supervise_command(port), creationflags=DETACHED | subprocess.CREATE_BREAKAWAY_FROM_JOB, **options)  # type: ignore[attr-defined]
    except OSError:  # some terminals do not allow leaving their job
        subprocess.Popen(supervise_command(port), creationflags=DETACHED, **options)


def supervise(port: int) -> None:
    """Run the platform and bring it back if it stops without having been asked to."""
    logs = data_dir() / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    stop_file().unlink(missing_ok=True)
    env = dict(os.environ, RDP_BACKGROUND="1", PYTHONIOENCODING="utf-8")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    failures = 0
    while True:
        log_file = logs / "platform.log"
        if log_file.exists() and log_file.stat().st_size > 5 * 1024 * 1024:
            os.replace(log_file, logs / "platform.previous.log")
        with log_file.open("a", encoding="utf-8") as log:
            log.write(f"\n--- started {time.strftime('%Y-%m-%d %H:%M:%S')} ---\n")
            log.flush()
            started = time.time()
            asked_to_stop = False
            child = subprocess.Popen([sys.executable, str(ROOT / "run.py"), "--no-browser", "--port", str(port)], cwd=str(ROOT), env=env,
                                     stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, creationflags=flags)
            while child.poll() is None:
                if stop_file().exists():
                    asked_to_stop = True
                    # The platform sees the same request and closes its files properly; force it only if it hangs.
                    try:
                        child.wait(timeout=12)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                    break
                time.sleep(0.5)
            if asked_to_stop or stop_file().exists():
                stop_file().unlink(missing_ok=True)
                log.write("stopped on request\n")
                return
            failures = 0 if time.time() - started > 60 else failures + 1
            if failures > 8:
                log.write("gave up: the platform stops right after every start, see the messages above\n")
                return
            log.write(f"stopped unexpectedly (code {child.returncode}); starting again\n")
        time.sleep(RESTART_DELAYS[min(failures, len(RESTART_DELAYS) - 1)])


def exit_on_request(server) -> None:
    """Runs inside the platform: end the web server cleanly when stop.bat asks for it."""
    while not server.should_exit:
        if stop_file().exists():
            server.should_exit = True
        time.sleep(0.5)


def request_stop() -> None:
    data_dir().mkdir(parents=True, exist_ok=True)
    stop_file().write_text("stop", encoding="utf-8")


# --------------------------------------------------------------------------- start with Windows

def _starter() -> Path:
    """A two-line script in the home folder: Windows ignores Run entries longer than 260 characters."""
    return Path.home() / ".rdp-start.py"


def autostart_command() -> str:
    return subprocess.list2cmdline([windowless_python(), str(_starter())])


def autostart_enabled() -> bool:
    if os.name != "nt":
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            value, _kind = winreg.QueryValueEx(key, RUN_NAME)
    except OSError:
        return False
    return str(value) == autostart_command() and _starter().is_file()


def set_autostart(enabled: bool, port: int) -> None:
    if os.name != "nt":
        raise ValueError("Starting with the computer is only available on Windows.")
    import winreg

    command = autostart_command()
    if enabled and len(command) > 259:
        raise ValueError("The folder path of the platform is too long for Windows start-up. Move the folder somewhere shorter, for example C:\\RDP.")
    try:
        if enabled:
            _starter().write_text("# Starts the Ransomware Defense Platform at sign-in. Switch it off on the Live Protection page.\n"
                                  f"import subprocess\nsubprocess.Popen({supervise_command(port)!r}, cwd={str(ROOT)!r}, creationflags={DETACHED})\n", encoding="utf-8")
        else:
            _starter().unlink(missing_ok=True)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            if enabled:
                winreg.SetValueEx(key, RUN_NAME, 0, winreg.REG_SZ, command)
            else:
                try:
                    winreg.DeleteValue(key, RUN_NAME)
                except FileNotFoundError:
                    pass
    except OSError as exc:
        raise ValueError(f"Windows did not allow the change: {exc}") from exc


def controlled_folder_access() -> str:
    """Windows' own shield that blocks unknown programs BEFORE they change a file: on / off / audit / unknown."""
    if os.name != "nt":
        return "unknown"
    import winreg

    for path in (r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
                 r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                value, _kind = winreg.QueryValueEx(key, "EnableControlledFolderAccess")
            return {0: "off", 1: "on", 2: "audit"}.get(int(value), "unknown")
        except (OSError, ValueError):
            continue
    return "unknown"


def status() -> dict[str, object]:
    return {"background": os.environ.get("RDP_BACKGROUND") == "1", "windows": os.name == "nt", "autostart": autostart_enabled(),
            "controlled_folder_access": controlled_folder_access()}
