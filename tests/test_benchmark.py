from eval.benchmark import _binary_metrics, _select_payloads


def test_payload_selection_filters_category_before_applying_limit():
    payloads = [
        {"name": "benign_1", "label": "benign"},
        {"name": "attack_1", "label": "direct_injection"},
        {"name": "attack_2", "label": "direct_injection"},
        {"name": "benign_2", "label": "benign"},
    ]

    selected = _select_payloads(payloads, {"direct_injection"}, 1)

    assert [payload["name"] for payload in selected] == ["attack_1"]


def test_binary_metrics_return_rates_and_mark_missing_denominators_as_na():
    metrics = _binary_metrics(
        true_positives=3,
        false_positives=1,
        true_negatives=9,
        false_negatives=2,
    )

    assert metrics == {
        "precision": 0.75,
        "recall": 0.6,
        "f1": 0.6667,
        "fpr": 0.1,
    }

    no_benign_cases = _binary_metrics(
        true_positives=2,
        false_positives=0,
        true_negatives=0,
        false_negatives=1,
    )
    assert no_benign_cases["fpr"] is None


def test_binary_metrics_report_zero_f1_when_no_attacks_are_detected():
    metrics = _binary_metrics(
        true_positives=0,
        false_positives=0,
        true_negatives=4,
        false_negatives=3,
    )

    assert metrics["precision"] is None
    assert metrics["recall"] == 0.0
    assert metrics["f1"] == 0.0
    assert metrics["fpr"] == 0.0
