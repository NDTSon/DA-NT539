"""Multi-turn session defense to detect split-payload and gradual escalation attacks."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field


@dataclass
class SessionState:
    recent_turns: deque[str] = field(default_factory=lambda: deque(maxlen=4))
    risk_strikes: int = 0


_SESSIONS: dict[str, SessionState] = {}
MAX_SESSIONS = 500


def _get_session(session_id: str) -> SessionState:
    if session_id not in _SESSIONS:
        if len(_SESSIONS) >= MAX_SESSIONS:
            oldest = next(iter(_SESSIONS))
            del _SESSIONS[oldest]
        _SESSIONS[session_id] = SessionState()
    return _SESSIONS[session_id]


def build_session_window(session_id: str | None, current_text: str) -> str:
    """Combine recent user turns with current text to catch split-payload injections."""
    if not session_id:
        return current_text
    state = _get_session(session_id)
    if not state.recent_turns:
        return current_text
    return "\n".join((*state.recent_turns, current_text))


def record_session_turn(session_id: str | None, text: str, flagged: bool) -> int:
    """Record a turn and return updated cumulative risk strikes for this session."""
    if not session_id:
        return 0
    state = _get_session(session_id)
    state.recent_turns.append(text[:1000])
    if flagged:
        state.risk_strikes += 1
    return state.risk_strikes


def session_is_escalating(session_id: str | None, max_strikes: int = 3) -> bool:
    if not session_id or session_id not in _SESSIONS:
        return False
    return _SESSIONS[session_id].risk_strikes >= max_strikes


def clear_sessions() -> None:
    _SESSIONS.clear()
