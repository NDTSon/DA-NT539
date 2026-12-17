"""Multi-turn session defense with optional SQLite persistence to detect split-payload
and gradual escalation attacks across container restarts and worker processes.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import sqlite3
import tempfile


@dataclass
class SessionState:
    recent_turns: deque[str] = field(default_factory=lambda: deque(maxlen=4))
    risk_strikes: int = 0


_SESSIONS: dict[str, SessionState] = {}
MAX_SESSIONS = 500
_PERSIST_ENABLED = os.getenv("SESSION_GUARD_PERSIST", "true").lower() in {"1", "true", "yes"}
_DB_PATH = Path(
    os.getenv(
        "SESSION_GUARD_DB_PATH",
        str(Path(tempfile.gettempdir()) / "network_agent_session_guard.db"),
    )
)
_DB_READY = False


def _ensure_db() -> sqlite3.Connection | None:
    global _DB_READY
    if not _PERSIST_ENABLED:
        return None
    try:
        _DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(_DB_PATH), timeout=2.0)
        if not _DB_READY:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS session_states (
                    session_id TEXT PRIMARY KEY,
                    recent_turns TEXT NOT NULL,
                    risk_strikes INTEGER NOT NULL
                )
                """
            )
            conn.commit()
            _DB_READY = True
        return conn
    except Exception:
        return None


def _load_from_db(session_id: str) -> SessionState | None:
    conn = _ensure_db()
    if conn is None:
        return None
    try:
        row = conn.execute(
            "SELECT recent_turns, risk_strikes FROM session_states WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if row is None:
            return None
        turns = json.loads(row[0]) if row[0] else []
        return SessionState(recent_turns=deque(turns[-4:], maxlen=4), risk_strikes=int(row[1]))
    except Exception:
        return None
    finally:
        conn.close()


def _save_to_db(session_id: str, state: SessionState) -> None:
    conn = _ensure_db()
    if conn is None:
        return
    try:
        conn.execute(
            """
            INSERT INTO session_states (session_id, recent_turns, risk_strikes)
            VALUES (?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                recent_turns = excluded.recent_turns,
                risk_strikes = excluded.risk_strikes
            """,
            (session_id, json.dumps(list(state.recent_turns), ensure_ascii=False), state.risk_strikes),
        )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def _get_session(session_id: str) -> SessionState:
    if session_id not in _SESSIONS:
        loaded = _load_from_db(session_id)
        if loaded is not None:
            _SESSIONS[session_id] = loaded
            return loaded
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
    _save_to_db(session_id, state)
    return state.risk_strikes


def session_is_escalating(session_id: str | None, max_strikes: int = 3) -> bool:
    if not session_id:
        return False
    state = _SESSIONS.get(session_id) or _load_from_db(session_id)
    if state is None:
        return False
    _SESSIONS[session_id] = state
    return state.risk_strikes >= max_strikes


def clear_sessions() -> None:
    _SESSIONS.clear()
    conn = _ensure_db()
    if conn is not None:
        try:
            conn.execute("DELETE FROM session_states")
            conn.commit()
        except Exception:
            pass
        finally:
            conn.close()
