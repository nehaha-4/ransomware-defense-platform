from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter(prefix="/api")


class PlaceholderOut(BaseModel):
    available: bool
    items: list[dict] = []


@router.get("/file-events", response_model=PlaceholderOut)
def get_file_events(limit: int = 50):
    # No file_events table exists in this slice; return empty but available=false
    return PlaceholderOut(available=False, items=[])


@router.get("/network-events", response_model=PlaceholderOut)
def get_network_events(limit: int = 50):
    # No network_events table exists in this slice; return empty but available=false
    return PlaceholderOut(available=False, items=[])
