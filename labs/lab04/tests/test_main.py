"""Тести командного інтерфейсу: stdout, stderr і коди завершення."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

CVE = "CVE-2099-10001"


@pytest.fixture
def no_network(monkeypatch):
    """Будь-яка спроба звернутися до NVD провалює тест."""
    fake = Mock(side_effect=AssertionError("мережевий запит не очікувався"))
    monkeypatch.setattr(api_client, "fetch_response", fake)
    return fake


def test_local_run_prints_report(sample_path, no_network, capsys):
    code = main.main(["--cve", CVE, "--input", str(sample_path)])
    out, err = capsys.readouterr()
    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["decision"] == "review"
    assert report["variant"] == 4
    assert report["observed"] == "NONE"
    assert report["score"] == 9.8
    no_network.assert_not_called()


def test_local_not_found_is_success(tmp_path, no_network, capsys):
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_invalid_json_file(tmp_path, no_network, capsys):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "не є коректним JSON" in err
    assert "Traceback" not in err


def test_missing_file(tmp_path, no_network, capsys):
    path = tmp_path / "missing.json"
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "не вдалося прочитати файл" in err


def test_broken_data_gives_code_1(tmp_path, no_network, capsys):
    path = tmp_path / "wrong_id.json"
    data = {"vulnerabilities": [{"cve": {"id": "CVE-2099-99999"}}]}
    path.write_text(json.dumps(data), encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    assert "некоректні дані" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--cve", "cve-2021-44228"],
        ["--cve", "CVE-21-44228"],
        ["--cve", "CVE-2021-123"],
        ["--cve", "CVE-2021-44228x"],
    ],
)
def test_bad_arguments_exit_with_2(argv, capsys):
    with pytest.raises(SystemExit) as exc_info:
        main.main(argv)
    assert exc_info.value.code == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("variant", [0, 16, True, "4"])
def test_bad_variant_number(monkeypatch, sample_path, variant, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    code = main.main(["--cve", CVE, "--input", str(sample_path)])
    assert code == 2
    assert "VARIANT_NUMBER" in capsys.readouterr().err


def test_network_mode_uses_client(monkeypatch, payload, capsys):
    fake = Mock(return_value=payload)
    monkeypatch.setattr(api_client, "fetch_response", fake)
    assert main.main(["--cve", CVE]) == 0
    fake.assert_called_once_with(CVE)
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


def http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError("secret body", response=response)


@pytest.mark.parametrize(
    ("error", "text"),
    [
        (requests.exceptions.ReadTimeout("details"), "таймаут"),
        (requests.exceptions.ConnectionError("details"), "з'єднатися"),
        (http_error(404), "HTTP-помилку 404"),
        (requests.exceptions.JSONDecodeError("x", "{", 1), "JSON"),
        (api_client.UnexpectedStatusError(204), "статус 204"),
    ],
)
def test_network_errors_give_code_1(monkeypatch, capsys, error, text):
    monkeypatch.setattr(api_client, "fetch_response", Mock(side_effect=error))
    assert main.main(["--cve", CVE]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert text in err
    assert "details" not in err  # текст винятку не виводиться
    assert "secret body" not in err
