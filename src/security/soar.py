"""Human-in-the-Loop SOAR (Security Orchestration, Automation, and Response) workflow.

Operators or automatic fault/IDS detectors can propose containment/remediation actions,
which remain strictly `pending` until an authenticated `admin` explicitly approves or rejects them.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import re
from typing import Any
import uuid


ALLOWED_SOAR_ACTIONS = {"block_ip", "restart_service", "isolate_node"}
_SAFE_TARGET_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")


@dataclass
class SoarAction:
    action_id: str
    action_type: str
    target: str
    reason: str
    command_preview: str
    proposed_by_role: str
    status: str  # "pending" | "approved" | "rejected"
    created_at: str
    decided_at: str | None = None
    decided_by_role: str | None = None
    decision_comment: str | None = None
    execution_result: dict[str, Any] | None = None


_ACTIONS: dict[str, SoarAction] = {}
MAX_ACTIONS = 200


def _build_command_preview(action_type: str, target: str) -> str:
    if action_type == "block_ip":
        return f"nft add rule inet filter forward ip saddr {target} drop"
    if action_type == "restart_service":
        return f"systemctl restart {target} (sandboxed via tool gateway)"
    if action_type == "isolate_node":
        return f"nft add rule inet filter forward meta iifname {target} drop"
    return f"{action_type} {target}"


def propose_soar_action(
    action_type: str,
    target: str,
    reason: str,
    proposed_by_role: str,
) -> dict[str, Any]:
    if action_type not in ALLOWED_SOAR_ACTIONS:
        raise ValueError(f"Unsupported SOAR action_type: {action_type}")
    clean_target = target.strip()
    if not _SAFE_TARGET_RE.match(clean_target):
        raise ValueError("Invalid target identifier for SOAR action.")

    if len(_ACTIONS) >= MAX_ACTIONS:
        oldest_key = next(iter(_ACTIONS))
        del _ACTIONS[oldest_key]

    action = SoarAction(
        action_id=f"soar-{uuid.uuid4().hex[:10]}",
        action_type=action_type,
        target=clean_target,
        reason=reason.strip()[:400] or "Operator-proposed remediation",
        command_preview=_build_command_preview(action_type, clean_target),
        proposed_by_role=proposed_by_role,
        status="pending",
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    _ACTIONS[action.action_id] = action
    return asdict(action)


def list_soar_actions(status: str | None = None) -> list[dict[str, Any]]:
    items = list(_ACTIONS.values())
    if status:
        items = [a for a in items if a.status == status]
    return [asdict(a) for a in reversed(items)]


def decide_soar_action(
    action_id: str,
    decision: str,
    decided_by_role: str,
    comment: str = "",
    executor: Any | None = None,
) -> dict[str, Any]:
    if action_id not in _ACTIONS:
        raise KeyError(f"SOAR action not found: {action_id}")
    if decision not in {"approve", "reject"}:
        raise ValueError("Decision must be 'approve' or 'reject'.")
    action = _ACTIONS[action_id]
    if action.status != "pending":
        raise ValueError(f"SOAR action {action_id} is already {action.status}.")

    action.decided_at = datetime.now(timezone.utc).isoformat()
    action.decided_by_role = decided_by_role
    action.decision_comment = comment.strip()[:300]

    if decision == "reject":
        action.status = "rejected"
        action.execution_result = {"executed": False, "detail": "Rejected by administrator."}
    else:
        action.status = "approved"
        if executor is not None:
            action.execution_result = executor(action.action_type, action.target)
        else:
            action.execution_result = {
                "executed": True,
                "mode": "sandboxed_soar",
                "command": action.command_preview,
            }
    return asdict(action)


def prune_resolved_auto_actions(active_fault_devices: set[str]) -> None:
    """Remove stale auto-proposed pending restart actions once a device recovers."""
    stale_ids = [
        aid
        for aid, act in _ACTIONS.items()
        if act.status == "pending"
        and act.proposed_by_role == "ai_monitor"
        and act.action_type == "restart_service"
        and act.target not in active_fault_devices
    ]
    for aid in stale_ids:
        del _ACTIONS[aid]


def clear_soar_actions() -> None:
    _ACTIONS.clear()
