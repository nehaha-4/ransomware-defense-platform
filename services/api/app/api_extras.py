"""Backups and recovery, alert notifications (email / Telegram) and PDF reports."""

from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from services.api.app.api_response_center import get_center_session
from services.api.app.backup import BACKUP
from services.api.app.canary import CANARY
from services.api.app.external_backup import EXTERNAL, suggestions
from services.api.app.notify import NOTIFIER

router = APIRouter(tags=["backup, alerts and reports"])


def _user(request: Request) -> str:
    claims = getattr(request.state, "user", None) or {}
    return str(claims.get("sub") or "operator")


# --------------------------------------------------------------------------- backups

class RestoreRequest(BaseModel):
    path: str = Field(min_length=1, max_length=2048)
    sha256: str | None = Field(default=None, max_length=64)


@router.get("/api/backups/status")
def backup_status() -> dict[str, Any]:
    return BACKUP.status()


@router.get("/api/backups/files")
def backup_files(q: str = Query("", max_length=200), limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
    return {"items": BACKUP.files(q, limit)}


@router.post("/api/backups/snapshot")
async def backup_now() -> dict[str, Any]:
    from services.api.app.live_monitor import LIVE

    if BACKUP.running_snapshot:
        raise HTTPException(status_code=409, detail="A backup is already running.")
    return await run_in_threadpool(BACKUP.snapshot, LIVE.monitored_roots(), reason="manual")


@router.post("/api/backups/restore")
def restore_file(body: RestoreRequest) -> dict[str, Any]:
    result = BACKUP.restore(body.path, body.sha256)
    if result["status"] == "failed":
        raise HTTPException(status_code=409, detail=result["detail"])
    return result


@router.post("/api/backups/recover-all")
def recover_all(request: Request) -> dict[str, Any]:
    """One click: restore a clean copy of every file that ransomware damaged (quarantined or removed threats)."""
    from services.api.app.protection import PROTECTION

    results = []
    for threat in PROTECTION.queue(None, 1000):
        if threat["state"] not in {"quarantined", "deleted", "held"} or (threat.get("recovery") or {}).get("status") == "succeeded":
            continue
        if not threat.get("path") or str(threat["path"]).startswith("upload://") or CANARY.is_decoy_copy(threat["path"]):
            continue
        if BACKUP.find_clean_copy(threat["path"]) is None:
            results.append({"name": threat["name"], "status": "not_available", "detail": "No clean backup exists."})
            continue
        try:
            updated = PROTECTION.act(threat["id"], "recover", _user(request))
            results.append({"name": threat["name"], "status": "succeeded", "detail": updated["history"][-1]["note"]})
        except ValueError as exc:
            results.append({"name": threat["name"], "status": "failed", "detail": str(exc)})
    done = sum(1 for r in results if r["status"] == "succeeded")
    return {"restored": done, "results": results,
            "summary": f"Restored {done} file(s)." if done else "Nothing needed restoring, or no clean backups exist yet."}


# --------------------------------------------------------------------------- second copy (USB drive or cloud folder)

class ExternalTarget(BaseModel):
    path: str = Field(min_length=1, max_length=1024)


@router.get("/api/backups/external")
def external_status() -> dict[str, Any]:
    return EXTERNAL.status()


@router.get("/api/backups/external/suggestions")
def external_suggestions() -> dict[str, Any]:
    return {"items": suggestions()}


@router.put("/api/backups/external")
def choose_external(body: ExternalTarget) -> dict[str, Any]:
    try:
        return EXTERNAL.choose(body.path)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.delete("/api/backups/external")
def forget_external() -> dict[str, Any]:
    return EXTERNAL.forget()


@router.post("/api/backups/external/{action}")
async def external_action(action: Literal["copy", "check", "load"]) -> dict[str, Any]:
    job = {"copy": EXTERNAL.copy_now, "check": EXTERNAL.check, "load": EXTERNAL.load_list}[action]
    try:
        return await run_in_threadpool(job)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


# --------------------------------------------------------------------------- notifications

class EmailSettings(BaseModel):
    enabled: bool | None = None
    smtp_host: str | None = Field(default=None, max_length=255)
    smtp_port: int | None = Field(default=None, ge=1, le=65535)
    security: Literal["starttls", "ssl", "none"] | None = None
    username: str | None = Field(default=None, max_length=255)
    password: str | None = Field(default=None, max_length=255)
    sender: str | None = Field(default=None, max_length=255)
    recipients: str | None = Field(default=None, max_length=1000)


class TelegramSettings(BaseModel):
    enabled: bool | None = None
    bot_token: str | None = Field(default=None, max_length=200)
    chat_id: str | None = Field(default=None, max_length=64)


class NotifySettings(BaseModel):
    min_risk: int | None = Field(default=None, ge=25, le=100)
    dashboard_url: str | None = Field(default=None, max_length=255)
    email: EmailSettings | None = None
    telegram: TelegramSettings | None = None


@router.get("/api/notify/settings")
def notify_settings() -> dict[str, Any]:
    return NOTIFIER.public()


@router.put("/api/notify/settings")
def save_notify_settings(body: NotifySettings) -> dict[str, Any]:
    return NOTIFIER.save(body.model_dump(exclude_none=True))


@router.post("/api/notify/test/{channel}")
async def test_notification(channel: Literal["email", "telegram"]) -> dict[str, Any]:
    result = await run_in_threadpool(NOTIFIER.test, channel)
    if result["status"] != "sent":
        raise HTTPException(status_code=409, detail=result["detail"])
    return result


# --------------------------------------------------------------------------- reports

def _pdf(filename: str, data: bytes) -> Response:
    return Response(content=data, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"})


@router.get("/api/reports/incident/{case_id}.pdf")
def incident_pdf(case_id: UUID, request: Request, session=Depends(get_center_session)) -> Response:
    from services.api.app.reports import incident_report

    try:
        name, data = incident_report(session, case_id, generated_by=_user(request))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return _pdf(name, data)


@router.get("/api/reports/summary.pdf")
def summary_pdf(request: Request, days: int = Query(7, ge=1, le=90), session=Depends(get_center_session)) -> Response:
    from services.api.app.reports import summary_report

    name, data = summary_report(session, days=days, generated_by=_user(request))
    return _pdf(name, data)
