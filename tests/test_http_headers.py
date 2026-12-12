
import ssl
from unittest.mock import MagicMock, patch

from modules.http_headers import inspect_headers


PUBLIC_IP = "93.184.216.34"
PRIVATE_IP = "192.168.1.10"


def make_mock_socket(response):
    sock = MagicMock()
    sock.__enter__.return_value = sock
    sock.makefile.return_value.readline.side_effect = response
    return sock


def test_private_ip_is_never_connected():
    with patch(
        "modules.http_headers.socket.create_connection"
    ) as connection:
        result = inspect_headers(
            "example.com",
            [PRIVATE_IP],
            https=True
        )

    connection.assert_not_called()
    assert result["status"] == "error"
    assert "No usable public IP" in result["message"]


def test_public_ip_is_connection_destination():
    response = [
        b"HTTP/1.1 200 OK\r\n",
        b"Content-Type: text/html\r\n",
        b"\r\n"
    ]

    mock_socket = make_mock_socket(response)

    with patch(
        "modules.http_headers.socket.create_connection",
        return_value=mock_socket
    ) as connection:

        result = inspect_headers(
            "example.com",
            [PUBLIC_IP],
            https=False
        )

    connection.assert_called_once_with(
        (PUBLIC_IP, 80),
        timeout=5
    )
    assert result["status"] == "success"


def test_https_uses_hostname_for_sni():
    response = [
        b"HTTP/1.1 200 OK\r\n",
        b"\r\n"
    ]

    mock_socket = make_mock_socket(response)

    with patch(
        "modules.http_headers.socket.create_connection",
        return_value=mock_socket
    ), patch(
        "modules.http_headers.ssl.create_default_context"
    ) as context_factory:

        context_factory.return_value.wrap_socket.return_value = (
            mock_socket
        )

        result = inspect_headers(
            "example.com",
            [PUBLIC_IP],
            https=True
        )

    context_factory.return_value.wrap_socket.assert_called_once_with(
        mock_socket,
        server_hostname="example.com"
    )
    assert result["status"] == "success"


def test_http_request_preserves_hostname():
    response = [
        b"HTTP/1.1 200 OK\r\n",
        b"\r\n"
    ]

    mock_socket = make_mock_socket(response)

    with patch(
        "modules.http_headers.socket.create_connection",
        return_value=mock_socket
    ):
        result = inspect_headers(
            "example.com",
            [PUBLIC_IP],
            https=False
        )

    sent_data = mock_socket.sendall.call_args[0][0]

    assert b"Host: example.com" in sent_data
    assert result["status"] == "success"


def test_redirect_is_not_followed():
    response = [
        b"HTTP/1.1 301 Moved Permanently\r\n",
        b"Location: https://other.example/\r\n",
        b"\r\n"
    ]

    mock_socket = make_mock_socket(response)

    with patch(
        "modules.http_headers.socket.create_connection",
        return_value=mock_socket
    ) as connection:
        result = inspect_headers(
            "example.com",
            [PUBLIC_IP],
            https=False
        )

    connection.assert_called_once()
    assert result["status"] == "success"
    assert result["http_status"] == "HTTP/1.1 301 Moved Permanently"


def test_oversized_headers_are_rejected():
    response = [
        b"HTTP/1.1 200 OK\r\n",
        b"X-Test: " + b"A" * 65536 + b"\r\n"
    ]

    mock_socket = make_mock_socket(response)

    with patch(
        "modules.http_headers.socket.create_connection",
        return_value=mock_socket
    ):
        result = inspect_headers(
            "example.com",
            [PUBLIC_IP],
            https=False
        )

    assert result["status"] == "error"
    assert "too large" in result["message"].lower()


def test_connection_failure_is_handled():
    with patch(
        "modules.http_headers.socket.create_connection",
        side_effect=OSError("Mock connection failure")
    ):
        result = inspect_headers(
            "example.com",
            [PUBLIC_IP],
            https=False
        )

    assert result["status"] == "error"
    assert "Mock connection failure" in result["message"]


def test_certificate_verification_failure_is_handled():
    mock_socket = make_mock_socket([])

    with patch(
        "modules.http_headers.socket.create_connection",
        return_value=mock_socket
    ), patch(
        "modules.http_headers.ssl.create_default_context"
    ) as context_factory:

        context_factory.return_value.wrap_socket.side_effect = (
            ssl.SSLCertVerificationError(
                "Mock certificate verification failure"
            )
        )

        result = inspect_headers(
            "example.com",
            [PUBLIC_IP],
            https=True
        )

    assert result["status"] == "error"


def test_private_ip_is_skipped_before_public_ip():
    response = [
        b"HTTP/1.1 200 OK\r\n",
        b"\r\n"
    ]

    mock_socket = make_mock_socket(response)

    with patch(
        "modules.http_headers.socket.create_connection",
        return_value=mock_socket
    ) as connection:
        result = inspect_headers(
            "example.com",
            [PRIVATE_IP, PUBLIC_IP],
            https=False
        )

    connection.assert_called_once_with(
        (PUBLIC_IP, 80),
        timeout=5
    )
    assert result["status"] == "success"



def test_duplicate_security_headers_are_reported():
    response = [
        b"HTTP/1.1 200 OK\r\n",
        b"X-Frame-Options: DENY\r\n",
        b"X-Frame-Options: SAMEORIGIN\r\n",
        b"\r\n"
    ]

    mock_socket = make_mock_socket(response)

    with patch(
        "modules.http_headers.socket.create_connection",
        return_value=mock_socket
    ):
        result = inspect_headers(
            "example.com",
            [PUBLIC_IP],
            https=False
        )

    assert result["status"] == "success"
    assert "X-Frame-Options" in result["duplicate_headers"]
    assert "X-Frame-Options" in result["conflicting_headers"]


def test_malformed_status_line_is_rejected():
    response = [
        b"INVALID RESPONSE\r\n",
        b"\r\n"
    ]

    mock_socket = make_mock_socket(response)

    with patch(
        "modules.http_headers.socket.create_connection",
        return_value=mock_socket
    ):
        result = inspect_headers(
            "example.com",
            [PUBLIC_IP],
            https=False
        )

    assert result["status"] == "error"
    assert "Malformed" in result["message"]


def test_socket_timeout_is_configured():
    response = [
        b"HTTP/1.1 200 OK\r\n",
        b"\r\n"
    ]

    mock_socket = make_mock_socket(response)

    with patch(
        "modules.http_headers.socket.create_connection",
        return_value=mock_socket
    ):
        inspect_headers(
            "example.com",
            [PUBLIC_IP],
            https=False
        )

    mock_socket.settimeout.assert_called()


def test_socket_read_timeout_is_handled():
    mock_socket = make_mock_socket([
        TimeoutError("simulated read timeout")
    ])

    with patch(
        "modules.http_headers.socket.create_connection",
        return_value=mock_socket
    ):
        result = inspect_headers(
            "example.com",
            [PUBLIC_IP],
            https=False
        )

    assert result["status"] == "error"
    assert "timeout" in result["message"].lower()
