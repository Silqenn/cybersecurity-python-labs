"""Перевірка відповіді NVD і правило відбору за варіантом.

Функції працюють лише з аргументами: не читають файлів і змінних
середовища, не роблять HTTP-запитів, нічого не друкують і не змінюють
отриманий payload. Порушення контракту — NvdDataError (ValueError).
"""

import math
from typing import Any

# Номер варіанта -> (поріг T, поле cvssData, очікуване значення)
VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

# Допустимі значення полів cvssData (CVSS v3.1)
_IMPACT = frozenset({"NONE", "LOW", "HIGH"})
ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": _IMPACT,
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": _IMPACT,
    "integrityImpact": _IMPACT,
    "availabilityImpact": _IMPACT,
}

_MISSING = object()  # відрізняє відсутній ключ від значення None


class NvdDataError(ValueError):
    """Відповідь NVD порушує контракт (структура, тип чи значення)."""


def _optional_text(data: dict[str, Any], key: str, where: str) -> str | None:
    """Відсутнє поле -> None; наявне має бути непорожнім рядком."""
    value = data.get(key, _MISSING)
    if value is _MISSING:
        return None
    if not isinstance(value, str) or not value.strip():
        msg = f"{where}.{key} має бути непорожнім рядком"
        raise NvdDataError(msg)
    return value


def _english_description(cve: dict[str, Any]) -> str | None:
    """Перший непорожній англійський опис або None."""
    descriptions = cve.get("descriptions", _MISSING)
    if descriptions is _MISSING:
        return None
    if not isinstance(descriptions, list):
        msg = "cve.descriptions має бути списком"
        raise NvdDataError(msg)
    for item in descriptions:
        if not isinstance(item, dict):
            msg = "елементи cve.descriptions мають бути об'єктами"
            raise NvdDataError(msg)
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            msg = "lang і value в cve.descriptions мають бути рядками"
            raise NvdDataError(msg)
    for item in descriptions:
        if item["lang"] == "en" and item["value"].strip():
            return item["value"]
    return None


def _check_score(score: Any) -> float:
    """baseScore: скінченне число 0–10, не bool і не рядок."""
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        msg = "baseScore має бути числом"
        raise NvdDataError(msg)
    if not math.isfinite(score) or not 0 <= score <= 10:
        msg = "baseScore має бути скінченним числом від 0 до 10"
        raise NvdDataError(msg)
    return score


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Вибрати оцінку CVSS v3.1: перша Primary, інакше перша в списку."""
    metrics = cve.get("metrics", _MISSING)
    if metrics is _MISSING:
        return None
    if not isinstance(metrics, dict):
        msg = "cve.metrics має бути об'єктом"
        raise NvdDataError(msg)
    items = metrics.get("cvssMetricV31", _MISSING)
    if items is _MISSING:
        return None
    if not isinstance(items, list):
        msg = "metrics.cvssMetricV31 має бути списком"
        raise NvdDataError(msg)
    if not items:
        return None
    if not all(isinstance(item, dict) for item in items):
        msg = "елементи cvssMetricV31 мають бути об'єктами"
        raise NvdDataError(msg)
    chosen = next((item for item in items if item.get("type") == "Primary"), items[0])

    cvss_data = chosen.get("cvssData")
    if not isinstance(cvss_data, dict):
        msg = "cvssData має бути об'єктом"
        raise NvdDataError(msg)
    version = _optional_text(cvss_data, "version", "cvssData")
    if version is not None and version != "3.1":
        msg = 'cvssData.version має дорівнювати "3.1"'
        raise NvdDataError(msg)
    return {
        "score": _check_score(cvss_data.get("baseScore")),
        "source": _optional_text(chosen, "source", "cvssMetricV31"),
        "version": version,
        "vector": _optional_text(cvss_data, "vectorString", "cvssData"),
        "cvss_data": dict(cvss_data),  # копія: поле варіанта — у build_report
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевірити відповідь NVD і повернути внутрішній запис.

    Повертає None, якщо список vulnerabilities порожній. Інакше словник:
        cve_id      — ідентифікатор із відповіді;
        vuln_status — статус NVD або None;
        description — перший непорожній опис англійською або None;
        metric      — None (оцінки v3.1 немає або статус Rejected чи
                      відсутній) або словник score, source, version,
                      vector і cvss_data (копія вибраного cvssData).
    """
    if not isinstance(payload, dict):
        msg = "відповідь має бути JSON-об'єктом"
        raise NvdDataError(msg)
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 1:
        msg = "vulnerabilities має бути списком з 0 або 1 елемента"
        raise NvdDataError(msg)
    if not vulnerabilities:
        return None

    item = vulnerabilities[0]
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        msg = "елемент vulnerabilities має містити об'єкт cve"
        raise NvdDataError(msg)
    if cve.get("id") != cve_id:
        msg = "cve.id не збігається із запитаним ідентифікатором"
        raise NvdDataError(msg)

    status = _optional_text(cve, "vulnStatus", "cve")
    record: dict[str, Any] = {
        "cve_id": cve_id,
        "vuln_status": status,
        "description": _english_description(cve),
        "metric": None,
    }
    # Для Rejected і відсутнього статусу оцінки не аналізуються
    if status is not None and status != "Rejected":
        record["metric"] = _select_metric(cve)
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосувати правило варіанта: score >= T і cvssData[field] == expected.

    decision: not_found, rejected, insufficient_data, review або other.
    """
    if isinstance(variant, bool) or variant not in VARIANT_RULES:
        msg = "номер варіанта має бути цілим числом від 1 до 15"
        raise NvdDataError(msg)
    threshold, field, expected = VARIANT_RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]
    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report
    metric = record["metric"]
    if record["vuln_status"] is None or metric is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = metric["version"]
    report["score"] = metric["score"]
    report["score_source"] = metric["source"]
    report["vector"] = metric["vector"]
    observed = metric["cvss_data"].get(field, _MISSING)
    if observed is _MISSING:
        report["decision"] = "insufficient_data"
        return report
    # isinstance спершу: список чи словник не можна шукати у frozenset
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        msg = f"cvssData.{field} має недопустиме значення"
        raise NvdDataError(msg)

    report["observed"] = observed
    matches = metric["score"] >= threshold and observed == expected
    report["decision"] = "review" if matches else "other"
    return report
