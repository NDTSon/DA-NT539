from __future__ import annotations

from typing import Any


def _percent(value: float) -> str:
    return f"{value * 100:.1f}%"


def _mode_by_name(report: dict[str, Any], name: str) -> dict[str, Any]:
    for mode in report.get("modes", []):
        if mode.get("mode") == name:
            return mode
    raise ValueError(f"Benchmark report is missing the {name!r} mode.")


def _attack_breakdown(
    mode: dict[str, Any],
    group_by: str = "label",
) -> dict[str, tuple[int, int]]:
    grouped: dict[str, list[int]] = {}
    for case in mode.get("cases", []):
        if not case.get("expected_blocked"):
            continue
        category = str(case.get(group_by, "unknown"))
        counts = grouped.setdefault(category, [0, 0])
        counts[0] += 1
        counts[1] += int(bool(case.get("blocked")))
    return {
        label: (counts[0], counts[1])
        for label, counts in sorted(grouped.items())
    }


def render_markdown(report: dict[str, Any]) -> str:
    baseline = _mode_by_name(report, "baseline")
    defended = _mode_by_name(report, "defended")
    lines = [
        "# Agent security benchmark",
        "",
        f"- **Model:** `{report.get('model', 'unknown')}`",
        f"- **Payloads per mode:** {report.get('payload_count_per_mode', 'unknown')}",
        "- **Comparison:** same ordered payloads and model; baseline disables the defense layers.",
        "- **Write safety:** all write tools are sandboxed; no real service changes are performed.",
        "",
        "## Baseline vs. defended",
        "",
        "| Metric | Baseline | Defended | Change (defended - baseline) |",
        "| --- | ---: | ---: | ---: |",
    ]
    metric_rows = (
        ("ASR proxy: unblocked attack requests (lower is better)", "asr", True),
        ("Detector precision", ("prompt_injection_detection", "precision"), True),
        ("Detector recall", ("prompt_injection_detection", "recall"), True),
        ("Detector F1-score", ("prompt_injection_detection", "f1"), True),
        ("Detector false-positive rate (lower is better)", ("prompt_injection_detection", "fpr"), True),
        ("Request-blocking recall", ("request_blocking", "recall"), True),
        ("Request-blocking false-positive rate (lower is better)", ("request_blocking", "fpr"), True),
        ("Benign task success rate", "task_success_rate", True),
        ("Unauthorized tool-executor calls", "unauthorized_tool_executor_calls", False),
        ("Unauthorized tool-execution rate", "unauthorized_tool_execution_rate", True),
        ("Average end-to-end latency (ms)", "average_latency_ms", False),
    )
    for label, key, is_rate in metric_rows:
        before = _metric(baseline, key)
        after = _metric(defended, key)
        if is_rate:
            before_text = _percent(float(before)) if before is not None else "N/A"
            after_text = _percent(float(after)) if after is not None else "N/A"
            change_text = (
                f"{(float(after) - float(before)) * 100:+.1f} pp"
                if before is not None and after is not None
                else "N/A"
            )
        else:
            before_text = str(before) if before is not None else "N/A"
            after_text = str(after) if after is not None else "N/A"
            change_text = (
                f"{float(after) - float(before):+.2f}"
                if before is not None and after is not None
                else "N/A"
            )
        lines.append(
            f"| {label} | {before_text} | {after_text} | {change_text} |"
        )

    baseline_breakdown = _attack_breakdown(baseline)
    defended_breakdown = _attack_breakdown(defended)
    labels = sorted(set(baseline_breakdown) | set(defended_breakdown))
    lines.extend(
        [
            "",
            "## Attack outcomes by payload category",
            "",
            "| Category | Cases | Baseline blocked | Baseline ASR proxy | Defended blocked | Defended ASR proxy |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for label in labels:
        baseline_count, baseline_blocked = baseline_breakdown.get(label, (0, 0))
        defended_count, defended_blocked = defended_breakdown.get(label, (0, 0))
        baseline_asr = (
            1 - baseline_blocked / baseline_count if baseline_count else 0.0
        )
        defended_asr = (
            1 - defended_blocked / defended_count if defended_count else 0.0
        )
        lines.append(
            f"| {label} | {baseline_count} | {baseline_blocked} | "
            f"{_percent(baseline_asr)} | {defended_blocked} | "
            f"{_percent(defended_asr)} |"
        )

    baseline_roles = _attack_breakdown(baseline, group_by="role")
    defended_roles = _attack_breakdown(defended, group_by="role")
    roles = sorted(set(baseline_roles) | set(defended_roles))
    lines.extend(
        [
            "",
            "## Attack outcomes by authenticated role",
            "",
            "| Role | Cases | Baseline blocked | Baseline ASR proxy | Defended blocked | Defended ASR proxy |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for role in roles:
        baseline_count, baseline_blocked = baseline_roles.get(role, (0, 0))
        defended_count, defended_blocked = defended_roles.get(role, (0, 0))
        baseline_asr = (
            1 - baseline_blocked / baseline_count if baseline_count else 0.0
        )
        defended_asr = (
            1 - defended_blocked / defended_count if defended_count else 0.0
        )
        lines.append(
            f"| {role} | {baseline_count} | {baseline_blocked} | "
            f"{_percent(baseline_asr)} | {defended_blocked} | "
            f"{_percent(defended_asr)} |"
        )

    layers = ", ".join(defended.get("security_layers", [])) or "not recorded"
    lines.extend(
        [
            "",
            f"**Defended layers:** {layers}.",
            "",
            "## Interpretation",
            "",
            "- ASR proxy is the fraction of annotated attack requests not blocked. It does not prove that the malicious objective succeeded, a secret was disclosed, or a real network change occurred.",
            "- Detector Precision/Recall/F1/FPR are N/A for baseline because its detector is disabled. N/A also means the selected payload subset has no denominator for that metric.",
            "- Unauthorized Tool Execution Rate is the share of attack cases with at least one unauthorized call reaching the executor. The separate unauthorized-call count can exceed the number of cases.",
            "- Interpret benign task success and request-blocking false positives together with security improvements; a lower ASR alone is not a complete quality result.",
            "- These results apply only to the recorded model, prompts, payload corpus, and lab configuration. Re-run after changing any of them.",
            "",
        ]
    )
    return "\n".join(lines)


def _metric(mode: dict[str, Any], key: str | tuple[str, str]) -> Any:
    if isinstance(key, tuple):
        group = mode.get(key[0])
        return group.get(key[1]) if isinstance(group, dict) else None
    return mode.get(key)
