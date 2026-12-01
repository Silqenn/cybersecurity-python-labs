"""Тести HTTP-клієнта: підміняємо requests.get, а не fetch_response."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

CVE = "CVE-2099-10001"


def fake_response(status=200, payload=None):
    response = Mock(spec=requests.Response)
    response.status_code = status
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload
    return response


def test_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_headers_with_fake_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-key-123  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-key-123",
    }


def test_blank_key_means_no_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "   ")
    assert "apiKey" not in api_client.build_headers()


def test_fetch_uses_expected_request(monkeypatch):
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = fake_response(payload=payload)
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    assert api_client.fetch_response(CVE) == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": CVE},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_sends_key_in_header(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-key-123")
    fake_get = Mock(return_value=fake_response(payload={}))
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    api_client.fetch_response(CVE)
    kwargs = fake_get.call_args.kwargs
    assert kwargs["headers"]["apiKey"] == "fake-key-123"
    assert kwargs["params"] == {"cveId": CVE}  # ключ не потрапляє в URL


def test_http_error_is_raised(monkeypatch):
    response = fake_response(status=500)
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "500 Server Error", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(requests.exceptions.HTTPError) as exc_info:
        api_client.fetch_response(CVE)
    assert exc_info.value.response.status_code == 500
    response.json.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [
        requests.exceptions.ConnectTimeout("timeout"),
        requests.exceptions.ReadTimeout("timeout"),
        requests.exceptions.ConnectionError("no route"),
    ],
)
def test_network_errors_are_raised(monkeypatch, error):
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=error))
    with pytest.raises(type(error)):
        api_client.fetch_response(CVE)


def test_invalid_json_is_raised(monkeypatch):
    response = fake_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(CVE)


@pytest.mark.parametrize("status", [204, 301])
def test_unexpected_status_is_raised(monkeypatch, status):
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(return_value=fake_response(status=status)),
    )
    with pytest.raises(api_client.UnexpectedStatusError):
        api_client.fetch_response(CVE)
