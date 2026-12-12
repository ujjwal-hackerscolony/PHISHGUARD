import ssl
import pytest
from unittest.mock import MagicMock, patch

from modules import url_scanner


PUBLIC_IPV4 = "93.184.216.34"
HOST = "example.com"
URL = "https://example.com/check?q=1"


@patch("modules.url_scanner.HTTPSConnectionPool", create=True)
def test_https_uses_validated_ip_and_original_hostname(mock_pool):
    response = MagicMock()
    response.status = 200
    response.headers = {}
    mock_pool.return_value.urlopen.return_value = response

    url_scanner.inspect_http(URL, [PUBLIC_IPV4])

    mock_pool.assert_called_once()
    args, kwargs = mock_pool.call_args

    assert args[0] == PUBLIC_IPV4
    assert kwargs["assert_hostname"] == HOST
    assert kwargs["server_hostname"] == HOST
    assert kwargs["cert_reqs"] == ssl.CERT_REQUIRED
    assert kwargs["ca_certs"]
    response.close.assert_called_once()


@patch("modules.url_scanner.HTTPConnectionPool", create=True)
def test_http_uses_validated_ip_and_original_host_header(mock_pool):
    response = MagicMock()
    response.status = 200
    response.headers = {}
    mock_pool.return_value.urlopen.return_value = response

    url_scanner.inspect_http(
        "http://example.com/check?q=1",
        [PUBLIC_IPV4]
    )

    mock_pool.assert_called_once()
    args, kwargs = mock_pool.call_args

    assert args[0] == PUBLIC_IPV4

    request_args, request_kwargs = (
        mock_pool.return_value.urlopen.call_args
    )

    assert request_args[0] == "HEAD"
    assert request_args[1] == "/check?q=1"
    assert request_kwargs["headers"]["Host"] == HOST
    assert request_kwargs["redirect"] is False
    assert request_kwargs["timeout"] == url_scanner.TIMEOUT
    response.close.assert_called_once()


def test_https_rejects_missing_validated_addresses():
    with patch(
        "modules.url_scanner.HTTPSConnectionPool", create=True
    ) as mock_pool:
        url_scanner.inspect_http(URL, [])

    mock_pool.assert_not_called()


@patch("modules.url_scanner.HTTPSConnectionPool", create=True)
def test_https_pool_is_closed_after_request_error(mock_pool):
    pool = mock_pool.return_value
    pool.urlopen.side_effect = OSError("connection failed")

    url_scanner.inspect_http(URL, [PUBLIC_IPV4])

    pool.close.assert_called_once()


@patch(
    "modules.url_scanner.HTTPSConnectionPool",
    create=True
)
def test_https_supports_validated_ipv6(mock_pool):
    ipv6 = "2606:2800:220:1:248:1893:25c8:1946"

    response = MagicMock()
    response.status = 200
    response.headers = {}
    mock_pool.return_value.urlopen.return_value = response

    url_scanner.inspect_http(URL, [ipv6])

    mock_pool.assert_called_once()
    assert mock_pool.call_args[0][0] == ipv6
    response.close.assert_called_once()


@patch(
    "modules.url_scanner.HTTPSConnectionPool",
    create=True
)
def test_https_never_connects_to_private_ip(mock_pool):
    url_scanner.inspect_http(URL, ["127.0.0.1"])

    mock_pool.assert_not_called()


@patch(
    "modules.url_scanner.HTTPSConnectionPool",
    create=True
)
def test_https_rejects_malformed_ip(mock_pool):
    url_scanner.inspect_http(URL, ["not-an-ip"])

    mock_pool.assert_not_called()


@patch(
    "modules.url_scanner.HTTPSConnectionPool",
    create=True
)
def test_https_response_is_closed_after_processing_error(mock_pool):
    response = MagicMock()
    response.status = 200
    type(response).headers = property(
        lambda self: (_ for _ in ()).throw(
            RuntimeError("header processing failed")
        )
    )
    mock_pool.return_value.urlopen.return_value = response

    with pytest.raises(RuntimeError, match="header processing failed"):
        url_scanner.inspect_http(URL, [PUBLIC_IPV4])

    response.close.assert_called_once()
    mock_pool.return_value.close.assert_called_once()
