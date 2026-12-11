"""Email and Telegram alerts for critical threats.

Off until an administrator fills in Settings. Secrets (SMTP password, bot token)
stay in data/notify.json on this PC and are never sent back to the browser.
Messages are sent in a background thread, at most one per channel every
COOLDOWN seconds; threats arriving in between are bundled into the next message.
"""

from __future__ import annotations

import json
import logging
import os
import smtplib
import ssl
import threading
import time
from email.message import EmailMessage
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

COOLDOWN = 60
SECRET_FIELDS = {("email", "password"), ("telegram", "bot_token")}
DEFAULTS: dict[str, Any] = {
    "min_risk": 75,
    "dashboard_url": "http://127.0.0.1:8000",
    "email": {"enabled": False, "smtp_host": "smtp.gmail.com", "smtp_port": 587, "security": "starttls",
              "username": "", "password": "", "sender": "", "recipients": ""},
    "telegram": {"enabled": False, "bot_token": "", "chat_id": ""},
}


def _path() -> Path:
    return Path(os.environ.get("RDP_DATA_DIR", Path(__file__).resolve().parents[3] / "data")) / "notify.json"


class Notifier:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pending: list[dict[str, Any]] = []
        self._last_sent: dict[str, float] = {}
        self._timer: threading.Timer | None = None
        self.history: list[dict[str, Any]] = []

    # ------------------------------------------------------------------ config
    def load(self) -> dict[str, Any]:
        config = json.loads(json.dumps(DEFAULTS))
        try:
            stored = json.loads(_path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            stored = {}
        for key, value in stored.items():
            if isinstance(value, dict) and isinstance(config.get(key), dict):
                config[key].update(value)
            else:
                config[key] = value
        return config

    def public(self) -> dict[str, Any]:
        config = self.load()
        for section, field in SECRET_FIELDS:
            config[section][f"{field}_set"] = bool(config[section].get(field))
            config[section][field] = ""
        config["history"] = self.history[-10:]
        return config

    def save(self, update: dict[str, Any]) -> dict[str, Any]:
        config = self.load()
        for key in ("min_risk", "dashboard_url"):
            if key in update and update[key] is not None:
                config[key] = update[key]
        for section in ("email", "telegram"):
            for field, value in (update.get(section) or {}).items():
                if field not in config[section] or value is None:
                    continue
                if (section, field) in SECRET_FIELDS and value == "":
                    continue  # empty means "keep the stored secret"
                config[section][field] = value
        path = _path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(config, indent=2), encoding="utf-8")
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return self.public()

    # ------------------------------------------------------------------ sending
    def _send_email(self, cfg: dict[str, Any], subject: str, body: str) -> None:
        recipients = [r.strip() for r in str(cfg.get("recipients") or "").replace(";", ",").split(",") if r.strip()]
        if not cfg.get("smtp_host") or not recipients:
            raise ValueError("Fill in the SMTP server and at least one recipient.")
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = cfg.get("sender") or cfg.get("username")
        message["To"] = ", ".join(recipients)
        message.set_content(body)
        port = int(cfg.get("smtp_port") or 587)
        context = ssl.create_default_context()
        if cfg.get("security") == "ssl":
            server: smtplib.SMTP = smtplib.SMTP_SSL(cfg["smtp_host"], port, timeout=15, context=context)
        else:
            server = smtplib.SMTP(cfg["smtp_host"], port, timeout=15)
            if cfg.get("security", "starttls") == "starttls":
                server.starttls(context=context)
        with server:
            if cfg.get("username"):
                server.login(cfg["username"], cfg.get("password") or "")
            server.send_message(message)

    def _send_telegram(self, cfg: dict[str, Any], text: str) -> None:
        import httpx

        if not cfg.get("bot_token") or not cfg.get("chat_id"):
            raise ValueError("Fill in the bot token and chat ID.")
        response = httpx.post(f"https://api.telegram.org/bot{cfg['bot_token']}/sendMessage",
                              json={"chat_id": cfg["chat_id"], "text": text, "disable_web_page_preview": True}, timeout=15)
        if response.status_code != 200:
            try:
                detail = response.json().get("description")
            except ValueError:
                detail = response.text[:200]
            raise ValueError(f"Telegram refused the message: {detail}")

    def send(self, subject: str, body: str, *, channels: list[str] | None = None) -> dict[str, dict[str, str]]:
        config = self.load()
        results: dict[str, dict[str, str]] = {}
        for channel in channels or ["email", "telegram"]:
            cfg = config[channel]
            if channels is None and not cfg.get("enabled"):
                continue
            try:
                if channel == "email":
                    self._send_email(cfg, subject, body)
                else:
                    self._send_telegram(cfg, f"{subject}\n\n{body}")
                results[channel] = {"status": "sent", "detail": "Delivered to the provider."}
                self._last_sent[channel] = time.time()
            except Exception as exc:
                logger.warning("%s alert failed: %s", channel, exc)
                results[channel] = {"status": "failed", "detail": str(exc)[:300]}
        if results:
            self.history.append({"at": time.time(), "subject": subject, "results": results})
            self.history = self.history[-50:]
        return results

    def test(self, channel: str) -> dict[str, str]:
        if channel not in ("email", "telegram"):
            raise ValueError("channel must be email or telegram")
        result = self.send("RDP test alert",
                           "This is a test from your Ransomware Defense Platform. Critical threats will be reported like this.",
                           channels=[channel])
        return result[channel]

    # ------------------------------------------------------------------ threats
    def threat(self, *, risk: int, title: str, details: list[str], action: str, link: str = "/protection") -> bool:
        """Queue an alert for a critical finding. Returns True if it will be sent."""
        config = self.load()
        if risk < int(config.get("min_risk") or 75):
            return False
        if not (config["email"].get("enabled") or config["telegram"].get("enabled")):
            return False
        with self._lock:
            self._pending.append({"risk": risk, "title": title, "details": details, "action": action, "at": time.time(),
                                  "url": str(config.get("dashboard_url") or "").rstrip("/") + link})
            if self._timer is None:
                wait = max(2.0, COOLDOWN - (time.time() - max(self._last_sent.values(), default=0)))
                self._timer = threading.Timer(wait, self._flush)
                self._timer.daemon = True
                self._timer.start()
        return True

    def _flush(self) -> None:
        with self._lock:
            items, self._pending, self._timer = self._pending, [], None
        if not items:
            return
        top = max(items, key=lambda item: item["risk"])
        subject = f"RDP ALERT: {top['title']} (risk {top['risk']}/100)" + (f" +{len(items) - 1} more" if len(items) > 1 else "")
        lines = []
        for item in items[:10]:
            lines.append(f"- {time.strftime('%H:%M:%S', time.localtime(item['at']))}  risk {item['risk']}  {item['title']}")
            lines.extend(f"    {d}" for d in item["details"][:4])
            lines.append(f"    Action taken: {item['action']}")
        lines.append("")
        lines.append(f"Open the dashboard: {top['url']}")
        self.send(subject, "\n".join(lines))


NOTIFIER = Notifier()
