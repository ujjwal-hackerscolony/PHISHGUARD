import ssl
from unittest.mock import MagicMock

import pytest
import urllib3

from modules import url_scanner


PUBLIC_IP = "93.184.216.34"


def make_response(status=200, headers=None):
    response = MagicMock()
    response.status = status
    response.headers = headers or {}
    return response


def test_inspect_http_success_and_closes_response(monkeypatch):
    response = make_response(
        200,
        {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
        },
    )
    pool = MagicMock()
    pool.urlopen.return_value = response

    monkeypatch.setattr(
        url_scanner,
        "HTTPSConnectionPool",
        lambda *args, **kwargs: pool,
    )

    url_scanner.inspect_http("https://example.com", [PUBLIC_IP])

    pool.urlopen.assert_called_once()
    assert pool.urlopen.call_args.args[0] == "HEAD"
    assert pool.urlopen.call_args.kwargs["redirect"] is False
    assert pool.urlopen.call_args.kwargs["retries"] is False
    assert response.close.called
    assert pool.close.called


def test_inspect_http_detects_redirect_without_following(monkeypatch):
    response = make_response(
        301,
        {"Location": "https://other.example/path"},
    )
    pool = MagicMock()
    pool.urlopen.return_value = response

    monkeypatch.setattr(
        url_scanner,
        "HTTPSConnectionPool",
        lambda *args, **kwargs: pool,
    )

    url_scanner.inspect_http(
        "https://example.com/start",
        [PUBLIC_IP],
    )

    pool.urlopen.assert_called_once()
    assert pool.urlopen.call_args.kwargs["redirect"] is False
    assert response.close.called
    assert pool.close.called


def test_inspect_http_handles_connection_exception(monkeypatch):
    pool = MagicMock()
    pool.urlopen.side_effect = urllib3.exceptions.HTTPError(
        "test connection failure"
    )

    monkeypatch.setattr(
        url_scanner,
        "HTTPSConnectionPool",
        lambda *args, **kwargs: pool,
    )

    url_scanner.inspect_http("https://example.com", [PUBLIC_IP])

    pool.close.assert_called_once()


def test_inspect_ssl_success_uses_ip_and_hostname(monkeypatch):
    raw_socket = MagicMock()
    secure_socket = MagicMock()
    secure_socket.getpeercert.return_value = {
        "issuer": ((("organizationName", "Test CA"),),),
        "notAfter": "Dec 31 23:59:59 2027 GMT",
    }

    connection = MagicMock()
    connection.__enter__.return_value = raw_socket

    tls_context = MagicMock()
    tls_context.wrap_socket.return_value.__enter__.return_value = secure_socket

    monkeypatch.setattr(
        url_scanner.socket,
        "create_connection",
        lambda address, timeout: (
            connection
            if address == (PUBLIC_IP, 443)
            else (_ for _ in ()).throw(AssertionError("Unexpected address"))
        ),
    )
    monkeypatch.setattr(
        url_scanner.ssl,
        "create_default_context",
        lambda: tls_context,
    )

    url_scanner.inspect_ssl("example.com", PUBLIC_IP)

    tls_context.wrap_socket.assert_called_once()
    assert (
        tls_context.wrap_socket.call_args.kwargs["server_hostname"]
        == "example.com"
    )
    assert connection.__enter__.called


def test_inspect_ssl_handles_connection_failure(monkeypatch):
    def fail_connection(*args, **kwargs):
        raise OSError("test connection failure")

    monkeypatch.setattr(
        url_scanner.socket,
        "create_connection",
        fail_connection,
    )

    url_scanner.inspect_ssl("example.com", PUBLIC_IP)


def test_inspect_http_closes_response_after_processing_error(monkeypatch):
    class BrokenHeaders:
        def __contains__(self, key):
            raise RuntimeError("simulated header processing error")

    response = make_response()
    response.headers = BrokenHeaders()

    pool = MagicMock()
    pool.urlopen.return_value = response

    monkeypatch.setattr(
        url_scanner,
        "HTTPSConnectionPool",
        lambda *args, **kwargs: pool,
    )

    with pytest.raises(RuntimeError, match="simulated header"):
        url_scanner.inspect_http("https://example.com", [PUBLIC_IP])

    response.close.assert_called_once()
    pool.close.assert_called_once()
