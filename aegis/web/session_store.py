from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass(frozen=True)
class StoredSession:
    session_id: str
    created_at: str
    updated_at: str
    data: dict[str, Any]


class SessionStore:
    """
    Demo-grade session store.

    - In-memory for speed.
    - Optional on-disk persistence so the UI can be refreshed during a demo.
    """

    def __init__(self, persist_dir: str | Path | None = ".aegis_runs"):
        self._lock = threading.RLock()
        self._sessions: dict[str, StoredSession] = {}
        self._persist_dir = Path(persist_dir) if persist_dir else None
        if self._persist_dir is not None:
            self._persist_dir.mkdir(parents=True, exist_ok=True)

    def create(self, initial: dict[str, Any]) -> StoredSession:
        session_id = str(uuid4())
        now = _utc_now_iso()
        stored = StoredSession(
            session_id=session_id,
            created_at=now,
            updated_at=now,
            data=initial,
        )
        with self._lock:
            self._sessions[session_id] = stored
            self._persist(stored)
        return stored

    def get(self, session_id: str) -> StoredSession | None:
        with self._lock:
            if session_id in self._sessions:
                return self._sessions[session_id]
        # Lazy load from disk if present
        if self._persist_dir is not None:
            path = self._persist_dir / session_id / "session.json"
            if path.is_file():
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                    data = raw.get("data") if isinstance(raw, dict) else None
                    if isinstance(data, dict):
                        stored = StoredSession(
                            session_id=session_id,
                            created_at=str(raw.get("created_at", "")),
                            updated_at=str(raw.get("updated_at", "")),
                            data=data,
                        )
                        with self._lock:
                            self._sessions[session_id] = stored
                        return stored
                except Exception:
                    return None
        return None

    def update(self, session_id: str, data: dict[str, Any]) -> StoredSession:
        now = _utc_now_iso()
        with self._lock:
            existing = self._sessions.get(session_id)
            created_at = existing.created_at if existing else now
            stored = StoredSession(
                session_id=session_id,
                created_at=created_at,
                updated_at=now,
                data=data,
            )
            self._sessions[session_id] = stored
            self._persist(stored)
            return stored

    def _persist(self, stored: StoredSession) -> None:
        if self._persist_dir is None:
            return
        run_dir = self._persist_dir / stored.session_id
        run_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "session_id": stored.session_id,
            "created_at": stored.created_at,
            "updated_at": stored.updated_at,
            "data": stored.data,
        }
        (run_dir / "session.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

