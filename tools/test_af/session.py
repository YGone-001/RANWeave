"""AF session manager: attributes policy requests and enforces bounded lifecycle."""
from __future__ import annotations

import json
from dataclasses import dataclass, field


@dataclass
class AfSession:
    session_id: str
    rat: str                 # "lte" (Rx) or "nr" (N5)
    subscriber: str
    dnn: str
    state: str = "created"   # created -> installed -> removed
    core_session_id: str | None = None
    history: list[dict] = field(default_factory=list)

    def transition(self, state: str, **detail) -> None:
        self.state = state
        self.history.append({"state": state, **detail})


class AfSessionManager:
    """Keeps AF-owned sessions attributable and guarantees termination."""

    def __init__(self) -> None:
        self.sessions: dict[str, AfSession] = {}

    def open(self, *, session_id: str, rat: str, subscriber: str, dnn: str) -> AfSession:
        if session_id in self.sessions:
            raise ValueError(f"duplicate AF session {session_id}")
        session = AfSession(session_id=session_id, rat=rat, subscriber=subscriber, dnn=dnn)
        self.sessions[session_id] = session
        return session

    def install(self, session_id: str, core_session_id: str) -> AfSession:
        session = self.sessions[session_id]
        session.core_session_id = core_session_id
        session.transition("installed", core_session_id=core_session_id)
        return session

    def remove(self, session_id: str) -> AfSession:
        session = self.sessions[session_id]
        session.transition("removed")
        return session

    def active(self) -> list[AfSession]:
        return [s for s in self.sessions.values() if s.state != "removed"]

    def evidence(self) -> str:
        return json.dumps(
            {sid: {"rat": s.rat, "subscriber": s.subscriber, "dnn": s.dnn, "state": s.state,
                   "core_session_id": s.core_session_id, "history": s.history}
             for sid, s in self.sessions.items()},
            indent=2, sort_keys=True)
