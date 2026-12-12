import socket

import pytest

from modules.url_scanner import validate_url, resolve_domain


# URL validation tests

def test_valid_https_url():
    url, parsed, host = validate_url("https://example.com")
    assert parsed.scheme == "https"
    assert host == "example.com"


def test_valid_http_url():
    url, parsed, host = validate_url("http://example.com")
    assert parsed.scheme == "http"
    assert host == "example.com"


def test_missing_scheme_defaults_to_https():
    url, parsed, host = validate_url("example.com")
    assert parsed.scheme == "https"
    assert host == "example.com"


def test_empty_url_is_rejected():
    with pytest.raises(ValueError):
        validate_url("")


def test_unsupported_scheme_is_rejected():
    with pytest.raises(ValueError):
        validate_url("ftp://example.com")


def test_url_credentials_are_rejected():
    with pytest.raises(ValueError):
        validate_url("https://user:pass@example.com")


def test_nonstandard_port_is_rejected():
    with pytest.raises(ValueError):
        validate_url("https://example.com:444")


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com:443",
        "https://example.com:80",
    ],
)
def test_scheme_port_mismatch_is_rejected(url):
    with pytest.raises(ValueError):
        validate_url(url)


# DNS validation tests — no real network requests

def test_public_ip_resolution(monkeypatch):
    def fake_getaddrinfo(host, port):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0))
        ]

    monkeypatch.setattr(
        socket, "getaddrinfo", fake_getaddrinfo
    )

    assert resolve_domain("example.com") == ["8.8.8.8"]


def test_private_ip_resolution_is_rejected(monkeypatch):
    def fake_getaddrinfo(host, port):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", 0))
        ]

    monkeypatch.setattr(
        socket, "getaddrinfo", fake_getaddrinfo
    )

    with pytest.raises(ValueError, match="non-public"):
        resolve_domain("example.com")


def test_dns_failure_is_handled(monkeypatch):
    def fake_getaddrinfo(host, port):
        raise socket.gaierror("DNS failure")

    monkeypatch.setattr(
        socket, "getaddrinfo", fake_getaddrinfo
    )

    with pytest.raises(ValueError, match="DNS resolution failed"):
        resolve_domain("example.com")


def test_empty_dns_results_are_rejected(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a: [])

    with pytest.raises(ValueError, match="no IP addresses"):
        resolve_domain("example.com")


def test_mixed_public_and_private_ips_are_rejected(monkeypatch):
    def fake_getaddrinfo(host, port):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.1", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    with pytest.raises(ValueError, match="non-public"):
        resolve_domain("example.com")


def test_invalid_resolved_ip_is_rejected(monkeypatch):
    def fake_getaddrinfo(host, port):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("invalid", 0))
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    with pytest.raises(ValueError):
        resolve_domain("example.com")


def test_malformed_port_is_rejected():
    with pytest.raises(ValueError):
        validate_url("https://example.com:invalid")
