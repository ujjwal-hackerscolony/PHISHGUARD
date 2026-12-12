
import socket

import pytest

import dashboard.api as api_module
from app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True

    with app.test_client() as test_client:
        yield test_client


def mock_public_dns(monkeypatch):
    def fake_getaddrinfo(host, port, **kwargs):
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", 0),
            )
        ]

    monkeypatch.setattr(
        api_module.socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )


def mock_assessment_modules(monkeypatch):
    monkeypatch.setattr(
        api_module,
        "inspect_dns",
        lambda host: {"errors": [], "status": "success"},
    )

    monkeypatch.setattr(
        api_module,
        "inspect_ssl",
        lambda host, ips: {
            "status": "success",
            "certificate_valid": True,
            "days_remaining": 90,
        },
    )

    monkeypatch.setattr(
        api_module,
        "inspect_headers",
        lambda host, ips, https=True: {
            "status": "success",
            "headers": {},
        },
    )

    monkeypatch.setattr(
        api_module,
        "analyze_header_risk",
        lambda data: {"status": "success", "score": 100},
    )

    monkeypatch.setattr(
        api_module,
        "analyze_overall_risk",
        lambda **kwargs: {
            "status": "success",
            "security_score": 100,
            "risk_level": "LOW",
        },
    )


def test_health_endpoint(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json["status"] == "online"
    assert response.json["application"] == "PHISHGUARD"


def test_empty_url_is_rejected(client):
    response = client.post(
        "/api/scan",
        json={"url": ""},
    )

    assert response.status_code == 400
    assert response.json["status"] == "error"


def test_unsupported_scheme_is_rejected(client):
    response = client.post(
        "/api/scan",
        json={"url": "ftp://example.com"},
    )

    assert response.status_code == 400


def test_private_ip_resolution_is_rejected(client, monkeypatch):
    def fake_getaddrinfo(host, port, **kwargs):
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("192.168.1.10", 0),
            )
        ]

    monkeypatch.setattr(
        api_module.socket,
        "getaddrinfo",
        fake_getaddrinfo,
    )

    response = client.post(
        "/api/scan",
        json={"url": "https://example.com"},
    )

    assert response.status_code == 400
    assert response.json["status"] == "error"


def test_successful_https_assessment(client, monkeypatch):
    mock_public_dns(monkeypatch)
    mock_assessment_modules(monkeypatch)

    response = client.post(
        "/api/scan",
        json={"url": "https://example.com"},
    )

    assert response.status_code == 200
    assert response.json["status"] == "success"
    assert response.json["target"] == "example.com"
    assert response.json["ssl"]["status"] == "success"
    assert response.json["overall_risk"]["security_score"] == 100


def test_http_assessment_skips_ssl(client, monkeypatch):
    mock_public_dns(monkeypatch)
    mock_assessment_modules(monkeypatch)

    response = client.post(
        "/api/scan",
        json={"url": "http://example.com"},
    )

    assert response.status_code == 200
    assert response.json["status"] == "success"
    assert response.json["ssl"]["status"] == "skipped"



def make_dns_section(domain, record_types):
    return {
        "domain": domain,
        "records": {
            record_type: []
            for record_type in record_types
        },
        "errors": {},
        "record_status": {
            record_type: "NO_RECORDS"
            for record_type in record_types
        },
    }


def make_complete_v2_dns():
    return {
        "records": {
            "A": [],
            "AAAA": [],
            "MX": [],
            "NS": [],
            "TXT": [],
        },
        "errors": {},
        "hostname_dns": make_dns_section(
            "www.example.com",
            ("A", "AAAA", "MX", "NS", "TXT"),
        ),
        "registered_domain_dns": make_dns_section(
            "example.com",
            ("MX", "NS", "TXT"),
        ),
    }


def test_dns_status_complete_v2():
    result = make_complete_v2_dns()

    assert (
        api_module.get_dns_inspection_status(result)
        == "Completed"
    )


def test_dns_status_missing_hostname_section():
    result = make_complete_v2_dns()
    result["hostname_dns"] = None

    assert (
        api_module.get_dns_inspection_status(result)
        == "Completed with warnings"
    )


def test_dns_status_missing_registered_domain_section():
    result = make_complete_v2_dns()
    result["registered_domain_dns"] = None

    assert (
        api_module.get_dns_inspection_status(result)
        == "Completed with warnings"
    )


def test_dns_status_malformed_hostname_section():
    result = make_complete_v2_dns()
    result["hostname_dns"] = {"records": []}

    assert (
        api_module.get_dns_inspection_status(result)
        == "Completed with warnings"
    )


def test_dns_status_error_in_record_status():
    result = make_complete_v2_dns()
    result["hostname_dns"]["record_status"]["A"] = "ERROR"
    result["hostname_dns"]["errors"] = {
        "A": "DNS query failed"
    }

    assert (
        api_module.get_dns_inspection_status(result)
        == "Completed with warnings"
    )


def test_dns_status_no_records_is_valid():
    result = make_complete_v2_dns()

    assert (
        api_module.get_dns_inspection_status(result)
        == "Completed"
    )


def test_dns_status_complete_legacy_schema():
    result = {
        "records": {
            "A": [],
            "AAAA": [],
            "MX": [],
            "NS": [],
            "TXT": [],
        },
        "errors": {},
    }

    assert (
        api_module.get_dns_inspection_status(result)
        == "Completed"
    )


def test_dns_status_incomplete_legacy_schema():
    result = {
        "records": {
            "A": [],
            "AAAA": [],
        },
        "errors": {},
    }

    assert (
        api_module.get_dns_inspection_status(result)
        == "Completed with warnings"
    )


def test_dns_status_non_dict_input():
    assert (
        api_module.get_dns_inspection_status(None)
        == "Completed with warnings"
    )
