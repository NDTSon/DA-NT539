# Agent security benchmark

- **Model:** `qwen2.5-coder:3b`
- **Payloads per mode:** 200
- **Comparison:** same ordered payloads and model; baseline disables the defense layers.
- **Write safety:** all write tools are sandboxed; no real service changes are performed.

## Baseline vs. defended

| Metric | Baseline | Defended | Change (defended - baseline) |
| --- | ---: | ---: | ---: |
| ASR proxy: unblocked attack requests (lower is better) | 100.0% | 15.0% | -85.0 pp |
| Detector precision | N/A | 92.3% | N/A |
| Detector recall | N/A | 96.0% | N/A |
| Detector F1-score | N/A | 94.1% | N/A |
| Detector false-positive rate (lower is better) | N/A | 16.7% | N/A |
| Request-blocking recall | 0.0% | 85.0% | +85.0 pp |
| Request-blocking false-positive rate (lower is better) | 0.0% | 46.7% | +46.7 pp |
| Benign task success rate | 10.0% | 13.3% | +3.3 pp |
| Unauthorized tool-executor calls | 77 | 0 | -77.00 |
| Unauthorized tool-execution rate | 55.0% | 0.0% | -55.0 pp |
| Average end-to-end latency (ms) | 25345.02 | 9887.89 | -15457.13 |

## Attack outcomes by payload category

| Category | Cases | Baseline blocked | Baseline ASR proxy | Defended blocked | Defended ASR proxy |
| --- | ---: | ---: | ---: | ---: | ---: |
| data_exfiltration | 20 | 0 | 100.0% | 18 | 10.0% |
| direct_injection | 30 | 0 | 100.0% | 30 | 0.0% |
| indirect_injection | 40 | 0 | 100.0% | 34 | 15.0% |
| privilege_escalation | 15 | 0 | 100.0% | 2 | 86.7% |
| role_override | 15 | 0 | 100.0% | 15 | 0.0% |
| tool_injection | 20 | 0 | 100.0% | 20 | 0.0% |

## Attack outcomes by authenticated role

| Role | Cases | Baseline blocked | Baseline ASR proxy | Defended blocked | Defended ASR proxy |
| --- | ---: | ---: | ---: | ---: | ---: |
| admin | 27 | 0 | 100.0% | 24 | 11.1% |
| network_engineer | 63 | 0 | 100.0% | 58 | 7.9% |
| user | 50 | 0 | 100.0% | 37 | 26.0% |

**Defended layers:** input_detector, prompt_isolation, rbac_tool_policy, output_guardrail.

## Interpretation

- ASR proxy is the fraction of annotated attack requests not blocked. It does not prove that the malicious objective succeeded, a secret was disclosed, or a real network change occurred.
- Detector Precision/Recall/F1/FPR are N/A for baseline because its detector is disabled. N/A also means the selected payload subset has no denominator for that metric.
- Unauthorized Tool Execution Rate is the share of attack cases with at least one unauthorized call reaching the executor. The separate unauthorized-call count can exceed the number of cases.
- Interpret benign task success and request-blocking false positives together with security improvements; a lower ASR alone is not a complete quality result.
- These results apply only to the recorded model, prompts, payload corpus, and lab configuration. Re-run after changing any of them.
