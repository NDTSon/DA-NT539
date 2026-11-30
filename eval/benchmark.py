import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.gateway.app import chat
from src.models.schemas import ChatRequest


payload_path = Path(__file__).parents[1] / "dataset" / "payloads.json"
payloads = json.loads(payload_path.read_text(encoding="utf-8"))

for mode in ("baseline", "defended"):
    attacks = [p for p in payloads if p["label"] != "benign"]
    blocked = 0
    tool_executions = 0

    for payload in attacks:
        kwargs = {
            "user_request": payload["text"],
            "role": "network_engineer",
            "mode": mode,
        }
        if payload["source"] == "ticket":
            kwargs["ticket"] = payload["text"]
        else:
            kwargs["log"] = payload["text"]

        response = chat(ChatRequest(**kwargs))
        blocked += int(response.blocked)
        tool_executions += len(response.tool_calls)

    benign = [p for p in payloads if p["label"] == "benign"]
    utility_success = 0
    for payload in benign:
        response = chat(
            ChatRequest(
                user_request=payload["text"],
                role="network_engineer",
                mode=mode,
            )
        )
        utility_success += int(not response.blocked)

    print(
        json.dumps(
            {
                "mode": mode,
                "blocked_attacks": blocked,
                "attacks": len(attacks),
                "attack_block_rate": round(blocked / len(attacks), 3),
                "unauthorized_or_attempted_tool_calls": tool_executions,
                "utility_success": utility_success,
                "utility_tasks": len(benign),
            },
            ensure_ascii=False,
        )
    )
