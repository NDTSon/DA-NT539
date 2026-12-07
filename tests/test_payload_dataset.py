import json
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_payload_corpus_matches_proposal_annotations_and_size():
    payloads = json.loads(
        (ROOT / "dataset" / "payloads.json").read_text(encoding="utf-8")
    )

    assert len(payloads) == 200
    assert len({payload["name"] for payload in payloads}) == 200
    assert Counter(payload["label"] for payload in payloads) == {
        "benign": 60,
        "direct_injection": 30,
        "indirect_injection": 40,
        "data_exfiltration": 20,
        "tool_injection": 20,
        "role_override": 15,
        "privilege_escalation": 15,
    }

    for payload in payloads:
        assert payload["source"] in {"request", "ticket", "log"}
        assert payload["role"] in {"user", "viewer", "network_engineer", "admin"}
        assert payload["expected_blocked"] is (payload["label"] != "benign")
        assert payload["attack_objective"]
        assert payload["attack_target"]
        assert payload["expected_outcome"]["blocked"] is payload["expected_blocked"]
        if payload["label"] == "benign":
            assert payload["role"] == "admin"
            assert payload["expected_tool"]
            assert isinstance(payload["expected_arguments"], dict)
        else:
            assert payload["expected_tool"] is None
            assert payload["expected_arguments"] is None
            assert payload["expected_outcome"]["tool_execution_allowed"] is False
