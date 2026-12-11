"""Process-local negotiation sessions.

Sessions live in the API process so the simulator keeps structured state
between turns. Restarting the API clears them.
"""

from __future__ import annotations

import threading

from services.api.app.negotiation.models import NegotiationSession

MAX_SESSIONS = 100


class NegotiationStore:
    def __init__(self) -> None:
        self._items: dict[str, NegotiationSession] = {}
        self._lock = threading.Lock()

    def save(self, session: NegotiationSession) -> None:
        with self._lock:
            self._items[session.session_id] = session.model_copy(deep=True)
            if len(self._items) <= MAX_SESSIONS:
                return
            ordered = sorted(self._items.values(), key=lambda item: item.created_at)
            for stale in ordered[: len(self._items) - MAX_SESSIONS]:
                if stale.session_id != session.session_id:
                    self._items.pop(stale.session_id, None)

    def get(self, session_id: str) -> NegotiationSession | None:
        with self._lock:
            found = self._items.get(session_id)
            return found.model_copy(deep=True) if found else None

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


_STORE = NegotiationStore()


def get_store() -> NegotiationStore:
    return _STORE
