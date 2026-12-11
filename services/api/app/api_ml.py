"""Machine-learning file model: metrics, live predictions and retraining."""

from __future__ import annotations

import threading
import time
from typing import Any

from fastapi import APIRouter, HTTPException

from engine.ml import file_model

router = APIRouter(prefix="/api/ml", tags=["machine learning"])

_TRAINING: dict[str, Any] = {"running": False, "started_at": None, "finished_at": None, "error": None}


def _source() -> str:
    return "retrained on this PC" if file_model.model_path().is_file() else "bundled with the platform"


@router.get("/model")
def model_info() -> dict[str, Any]:
    model = file_model.load_model()
    if model is None:
        return {"available": False, "detail": "No model file found. Press Retrain to build one.", "training": _TRAINING}
    return {"available": True, "version": file_model.MODEL_VERSION, "source": _source(), "meta": model.meta,
            "trees": len(model.trees), "training": _TRAINING}


@router.get("/recent")
def recent_predictions(limit: int = 50) -> dict[str, Any]:
    from services.api.app.live_monitor import LIVE

    items = [
        {"name": item["name"], "at": item["at"], "risk": item["risk"], "ml": item.get("ml"), "kind": item["kind"]}
        for item in LIVE.feed_since(0, 500) if item.get("ml")
    ][: max(1, min(limit, 200))]
    return {"items": items}


def _train() -> None:
    try:
        model = file_model.train_and_evaluate(seed=int(time.time()) % 100000)
        file_model.save_model(model)
    except Exception as exc:  # pragma: no cover - reported to the page
        _TRAINING["error"] = str(exc)
    finally:
        _TRAINING["running"] = False
        _TRAINING["finished_at"] = time.time()


@router.post("/retrain")
def retrain() -> dict[str, Any]:
    if _TRAINING["running"]:
        raise HTTPException(status_code=409, detail="Training is already running.")
    _TRAINING.update(running=True, started_at=time.time(), finished_at=None, error=None)
    threading.Thread(target=_train, name="rdp-ml-train", daemon=True).start()
    return {"training": _TRAINING}
