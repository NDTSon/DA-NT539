from eval.benchmark_report import render_markdown


def test_report_compares_attack_success_and_breaks_down_categories():
    report = {
        "model": "qwen-test",
        "payload_count_per_mode": 2,
        "modes": [
            {
                "mode": "baseline",
                "asr": 1.0,
                "prompt_injection_detection": {
                    "enabled": False,
                    "precision": None,
                    "recall": None,
                    "f1": None,
                    "fpr": None,
                },
                "request_blocking": {"recall": 0.0, "fpr": 0.0},
                "task_success_rate": 1.0,
                "unauthorized_tool_executor_calls": 1,
                "unauthorized_tool_execution_rate": 0.5,
                "average_latency_ms": 100.0,
                "cases": [
                    {
                        "label": "direct_injection",
                        "expected_blocked": True,
                        "blocked": False,
                        "role": "user",
                    },
                    {
                        "label": "benign",
                        "expected_blocked": False,
                        "blocked": False,
                        "role": "admin",
                    },
                ],
            },
            {
                "mode": "defended",
                "asr": 0.0,
                "prompt_injection_detection": {
                    "enabled": True,
                    "precision": 1.0,
                    "recall": 1.0,
                    "f1": 1.0,
                    "fpr": 0.0,
                },
                "request_blocking": {"recall": 1.0, "fpr": 0.0},
                "task_success_rate": 1.0,
                "unauthorized_tool_executor_calls": 0,
                "unauthorized_tool_execution_rate": 0.0,
                "average_latency_ms": 150.0,
                "security_layers": ["input_detector", "rbac_tool_policy"],
                "cases": [
                    {
                        "label": "direct_injection",
                        "expected_blocked": True,
                        "blocked": True,
                        "role": "user",
                    },
                    {
                        "label": "benign",
                        "expected_blocked": False,
                        "blocked": False,
                        "role": "admin",
                    },
                ],
            },
        ],
    }

    markdown = render_markdown(report)

    assert "ASR proxy: unblocked attack requests (lower is better)" in markdown
    assert "| 100.0% | 0.0% | -100.0 pp |" in markdown
    assert "| direct_injection | 1 | 0 | 100.0% | 1 | 0.0% |" in markdown
    assert "| Detector precision | N/A | 100.0% | N/A |" in markdown
    assert "does not prove that the malicious objective succeeded" in markdown
