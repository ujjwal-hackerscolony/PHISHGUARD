
import socket
import ssl
from unittest.mock import MagicMock, patch

import pytest

from modules.ssl_inspector import inspect_ssl


def make_certificate(days=90):
    from datetime import datetime, timedelta, timezone

    expiry = datetime.now(timezone.utc) + timedelta(days=days)

    return {
        "notAfter": expiry.strftime("%b %d %H:%M:%S %Y GMT"),
        "issuer": ((("organizationName", "Test CA"),),),
        "subject": ((("commonName", "example.com"),),),
    }


def make_tls_socket(cert=None):
    secure_sock = MagicMock()
    secure_sock.getpeercert.return_value = cert or make_certificate()
    secure_sock.version.return_value = "TLSv1.3"
    secure_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    return secure_sock


@patch("modules.ssl_inspector.ssl.create_default_context")
@patch("modules.ssl_inspector.socket.create_connection")
def test_valid_certificate(mock_connect, mock_context):
    secure_sock = make_tls_socket()
    mock_context.return_value.wrap_socket.return_value.__enter__.return_value = secure_sock

    result = inspect_ssl("example.com", ["93.184.216.34"])

    assert result["status"] == "success"
    assert result["certificate_valid"] is True
    assert result["tls_version"] == "TLSv1.3"
    assert result["issuer"] == "Test CA"
    assert result["subject"] == "example.com"


def test_missing_hostname_or_ips():
    result = inspect_ssl("", ["93.184.216.34"])

    assert result["status"] == "error"


@patch("modules.ssl_inspector.socket.create_connection")
def test_private_ip_is_not_connected(mock_connect):
    result = inspect_ssl("example.com", ["127.0.0.1"])

    mock_connect.assert_not_called()
    assert result["status"] == "error"


@patch("modules.ssl_inspector.ssl.create_default_context")
@patch("modules.ssl_inspector.socket.create_connection")
def test_certificate_verification_failure(mock_connect, mock_context):
    mock_context.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError(
        "certificate verify failed"
    )

    result = inspect_ssl("example.com", ["93.184.216.34"])

    assert result["status"] == "success"
    assert result["certificate_valid"] is False
    assert "validation_error" in result


@patch("modules.ssl_inspector.ssl.create_default_context")
@patch("modules.ssl_inspector.socket.create_connection")
def test_connection_failure(mock_connect, mock_context):
    mock_connect.side_effect = OSError("connection failed")

    result = inspect_ssl("example.com", ["93.184.216.34"])

    assert result["status"] == "error"


@patch("modules.ssl_inspector.ssl.create_default_context")
@patch("modules.ssl_inspector.socket.create_connection")
def test_original_hostname_is_used_for_sni(mock_connect, mock_context):
    secure_sock = make_tls_socket()
    mock_context.return_value.wrap_socket.return_value.__enter__.return_value = secure_sock

    inspect_ssl("example.com", ["93.184.216.34"])

    mock_context.return_value.wrap_socket.assert_called_once()
    args, kwargs = mock_context.return_value.wrap_socket.call_args

    assert kwargs["server_hostname"] == "example.com"


@patch("modules.ssl_inspector.ssl.create_default_context")
@patch("modules.ssl_inspector.socket.create_connection")
def test_expired_certificate_is_reported_invalid(mock_connect, mock_context):
    secure_sock = make_tls_socket(make_certificate(days=-2))
    mock_context.return_value.wrap_socket.return_value.__enter__.return_value = secure_sock

    result = inspect_ssl("example.com", ["93.184.216.34"])

    assert result["status"] == "success"
    assert result["certificate_valid"] is False
    assert result["days_remaining"] < 0


@patch("modules.ssl_inspector.ssl.create_default_context")
@patch("modules.ssl_inspector.socket.create_connection")
def test_missing_expiry_returns_error(mock_connect, mock_context):
    secure_sock = make_tls_socket({"issuer": (), "subject": ()})
    mock_context.return_value.wrap_socket.return_value.__enter__.return_value = secure_sock

    result = inspect_ssl("example.com", ["93.184.216.34"])

    assert result["status"] == "error"
    assert "expiry unavailable" in result["message"].lower()


@patch("modules.ssl_inspector.ssl.create_default_context")
@patch("modules.ssl_inspector.socket.create_connection")
def test_second_ip_succeeds_after_first_ip_verification_failure(
    mock_connect, mock_context
):
    secure_sock = make_tls_socket()
    tls_context = MagicMock()
    tls_context.__enter__.return_value = secure_sock

    mock_context.return_value.wrap_socket.side_effect = [
        ssl.SSLCertVerificationError("first IP verification failed"),
        tls_context
    ]

    result = inspect_ssl(
        "example.com",
        ["93.184.216.34", "1.1.1.1"]
    )

    assert result["status"] == "success"
    assert result["certificate_valid"] is True
    assert result["tls_version"] == "TLSv1.3"
    assert mock_context.return_value.wrap_socket.call_count == 2


@patch("modules.ssl_inspector.socket.create_connection")
def test_connection_timeout_is_reported(mock_connect):
    mock_connect.side_effect = TimeoutError("simulated connection timeout")

    result = inspect_ssl(
        "example.com",
        ["93.184.216.34"]
    )

    assert result["status"] == "error"
    assert "timeout" in result["message"].lower()


@patch("modules.ssl_inspector.ssl.create_default_context")
@patch("modules.ssl_inspector.socket.create_connection")
def test_second_ip_failure_after_first_verification_failure(
    mock_connect, mock_context
):
    mock_context.return_value.wrap_socket.side_effect = [
        ssl.SSLCertVerificationError("first IP verification failed"),
        OSError("second IP connection failed")
    ]

    result = inspect_ssl(
        "example.com",
        ["93.184.216.34", "1.1.1.1"]
    )

    assert result["status"] == "error"
    assert "second IP connection failed" in result["message"]
