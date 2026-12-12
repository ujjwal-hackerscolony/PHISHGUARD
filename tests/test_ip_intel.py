import ipaddress
import requests

from modules.ip_intel import get_ip_intelligence


def test_public_ip_success(monkeypatch):
    data = {
        "success": True,
        "ip": "8.8.8.8",
        "country": "United States",
        "connection": {"isp": "Example ISP"},
        "timezone": {"id": "America/Chicago"},
    }

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return data

    def fake_get(url, timeout):
        assert "8.8.8.8" in url
        assert timeout == 10
        return FakeResponse()

    monkeypatch.setattr(
        "modules.ip_intel.requests.get", fake_get
    )

    assert get_ip_intelligence("8.8.8.8") == data


def test_private_ip_is_rejected(monkeypatch):
    def unexpected_request(*args, **kwargs):
        raise AssertionError("Network request must not occur")

    monkeypatch.setattr(
        "modules.ip_intel.requests.get", unexpected_request
    )

    assert get_ip_intelligence("192.168.1.1") is None


def test_invalid_ip_is_rejected(monkeypatch):
    def unexpected_request(*args, **kwargs):
        raise AssertionError("Network request must not occur")

    monkeypatch.setattr(
        "modules.ip_intel.requests.get", unexpected_request
    )

    assert get_ip_intelligence("invalid-ip") is None


def test_api_reports_failure(monkeypatch):
    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"success": False}

    monkeypatch.setattr(
        "modules.ip_intel.requests.get",
        lambda *args, **kwargs: FakeResponse()
    )

    assert get_ip_intelligence("8.8.8.8") is None


def test_network_error_is_handled(monkeypatch):
    def fake_get(*args, **kwargs):
        raise requests.Timeout("Test timeout")

    monkeypatch.setattr(
        "modules.ip_intel.requests.get", fake_get
    )

    assert get_ip_intelligence("8.8.8.8") is None


def test_empty_optional_fields_are_handled(monkeypatch):
    data = {
        "success": True,
        "ip": "8.8.8.8",
        "connection": None,
        "timezone": None,
    }

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return data

    monkeypatch.setattr(
        "modules.ip_intel.requests.get",
        lambda *args, **kwargs: FakeResponse()
    )

    assert get_ip_intelligence("8.8.8.8") == data


def test_non_dictionary_api_response_is_handled(monkeypatch):
    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return []

    monkeypatch.setattr(
        "modules.ip_intel.requests.get",
        lambda *args, **kwargs: FakeResponse()
    )

    assert get_ip_intelligence("8.8.8.8") is None


def test_malformed_connection_field_is_handled(monkeypatch):
    data = {
        "success": True,
        "ip": "8.8.8.8",
        "connection": "unexpected",
        "timezone": {"id": "UTC"},
    }

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return data

    monkeypatch.setattr(
        "modules.ip_intel.requests.get",
        lambda *args, **kwargs: FakeResponse()
    )

    assert get_ip_intelligence("8.8.8.8") == data


def test_malformed_timezone_field_is_handled(monkeypatch):
    data = {
        "success": True,
        "ip": "8.8.8.8",
        "connection": {"isp": "Example ISP"},
        "timezone": "unexpected",
    }

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return data

    monkeypatch.setattr(
        "modules.ip_intel.requests.get",
        lambda *args, **kwargs: FakeResponse()
    )

    assert get_ip_intelligence("8.8.8.8") == data
