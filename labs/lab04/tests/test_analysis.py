"""Тести перевірки даних і правила варіанта 4.

Правило: score >= 8.0 і userInteraction == "NONE" -> review.
"""

import copy
import math

import pytest

from labs.lab04 import analysis

CVE = "CVE-2099-10001"
VARIANT = 4


def cve_of(payload):
    return payload["vulnerabilities"][0]["cve"]


def cvss_of(payload):
    return cve_of(payload)["metrics"]["cvssMetricV31"][0]["cvssData"]


def decide(payload):
    record = analysis.extract_record(payload, CVE)
    return analysis.build_report(record, CVE, VARIANT)


def test_sample_gives_review(payload):
    report = decide(payload)
    assert report == {
        "cve_id": CVE,
        "variant": 4,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {
            "threshold": 8.0,
            "field": "userInteraction",
            "expected": "NONE",
        },
        "observed": "NONE",
        "decision": "review",
    }


# Межа порога: змінюємо лише baseScore — це тест порівняння, не CVSS
@pytest.mark.parametrize(
    ("score", "expected"),
    [(7.9, "other"), (8.0, "review"), (8.1, "review")],
)
def test_threshold_boundary(payload, score, expected):
    cvss_of(payload)["baseScore"] = score
    assert decide(payload)["decision"] == expected


def test_high_score_with_other_value_is_other(payload):
    cvss_of(payload)["userInteraction"] = "REQUIRED"
    report = decide(payload)
    assert report["decision"] == "other"
    assert report["observed"] == "REQUIRED"


def test_not_found_keeps_only_request_fields(payload):
    payload["vulnerabilities"] = []
    report = decide(payload)
    assert report["decision"] == "not_found"
    assert report["cve_id"] == CVE
    assert report["variant"] == 4
    assert report["rule"]["field"] == "userInteraction"
    for key in ("description", "vuln_status", "score", "observed"):
        assert report[key] is None


def test_rejected_ignores_high_score(payload):
    cve_of(payload)["vulnStatus"] = "Rejected"
    report = decide(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"].startswith("Synthetic")
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_status_is_insufficient_data(payload):
    del cve_of(payload)["vulnStatus"]
    report = decide(payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None


@pytest.mark.parametrize("case", ["no_metrics", "no_v31", "empty_v31"])
def test_missing_score_is_insufficient_data(payload, case):
    cve = cve_of(payload)
    if case == "no_metrics":
        del cve["metrics"]
    elif case == "no_v31":
        cve["metrics"] = {}
    else:
        cve["metrics"]["cvssMetricV31"] = []
    report = decide(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_variant_field_is_insufficient_data(payload):
    del cvss_of(payload)["userInteraction"]
    report = decide(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("value", [None, "MAYBE", "none", 0, ["NONE"]])
def test_bad_variant_field_raises(payload, value):
    cvss_of(payload)["userInteraction"] = value
    record = analysis.extract_record(payload, CVE)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE, VARIANT)


@pytest.mark.parametrize("score", ["9.8", True, None, math.nan, math.inf, -0.1, 10.5])
def test_bad_score_raises(payload, score):
    cvss_of(payload)["baseScore"] = score
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("payload", []),
        ("vulnerabilities", {}),
        ("two_items", None),
        ("cve_id", "CVE-2099-99999"),
        ("metrics", None),
        ("cvss_list", {}),
        ("cvss_item", "Primary"),
        ("cvss_data", None),
        ("version", "3.0"),
        ("status", ""),
    ],
)
def test_broken_structure_raises(payload, path, value):
    cve = cve_of(payload)
    if path == "payload":
        payload = value
    elif path == "vulnerabilities":
        payload["vulnerabilities"] = value
    elif path == "two_items":
        payload["vulnerabilities"].append(copy.deepcopy(cve_of(payload)))
    elif path == "cve_id":
        cve["id"] = value
    elif path == "metrics":
        cve["metrics"] = value
    elif path == "cvss_list":
        cve["metrics"]["cvssMetricV31"] = value
    elif path == "cvss_item":
        cve["metrics"]["cvssMetricV31"] = [value]
    elif path == "cvss_data":
        cve["metrics"]["cvssMetricV31"][0]["cvssData"] = value
    elif path == "version":
        cvss_of(payload)["version"] = value
    else:
        cve["vulnStatus"] = value
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE)


def metric(kind, score, value, source):
    return {
        "source": source,
        "type": kind,
        "cvssData": {
            "version": "3.1",
            "baseScore": score,
            "userInteraction": value,
        },
    }


def test_primary_has_priority_over_earlier_secondary(payload):
    cve_of(payload)["metrics"]["cvssMetricV31"] = [
        metric("Secondary", 5.0, "REQUIRED", "vendor@example.invalid"),
        metric("Primary", 9.1, "NONE", "nvd@nist.gov"),
    ]
    report = decide(payload)
    assert report["score"] == 9.1
    assert report["score_source"] == "nvd@nist.gov"
    assert report["decision"] == "review"


def test_without_primary_first_metric_is_used(payload):
    cve_of(payload)["metrics"]["cvssMetricV31"] = [
        metric("Secondary", 4.3, "NONE", "first@example.invalid"),
        metric("Secondary", 9.9, "NONE", "second@example.invalid"),
    ]
    report = decide(payload)
    assert report["score"] == 4.3
    assert report["score_source"] == "first@example.invalid"
    assert report["decision"] == "other"


def test_missing_optional_fields_become_null(payload):
    cvss = cvss_of(payload)
    del cvss["version"], cvss["vectorString"]
    del cve_of(payload)["metrics"]["cvssMetricV31"][0]["source"]
    report = decide(payload)
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["score_source"] is None
    assert report["decision"] == "review"


def test_first_non_empty_english_description(payload):
    cve_of(payload)["descriptions"] = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "Second English text."},
    ]
    assert decide(payload)["description"] == "Second English text."


def test_payload_is_not_modified(payload):
    before = copy.deepcopy(payload)
    decide(payload)
    assert payload == before


@pytest.mark.parametrize("variant", [0, 16, True, "4"])
def test_build_report_rejects_bad_variant(variant):
    with pytest.raises(ValueError):
        analysis.build_report(None, CVE, variant)
