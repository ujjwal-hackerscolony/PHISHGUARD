from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver

from modules.dns_inspector import inspect_dns, RECORD_TYPES


def make_answer(records):
    answer = MagicMock()
    answer.rrset = records

    if records is not None:
        answer.__iter__.return_value = iter(records)

    return answer


@patch("modules.dns_inspector.dns.resolver.Resolver")
def test_dns_returns_all_record_types(resolver_class):
    resolver = resolver_class.return_value

    def fake_resolve(host, record_type, **kwargs):
        return make_answer([f"mock-{record_type}"])

    resolver.resolve.side_effect = fake_resolve

    result = inspect_dns("example.com")

    assert result["errors"] == {}
    assert set(result["records"]) == set(RECORD_TYPES)

    for record_type in RECORD_TYPES:
        assert result["records"][record_type] == [
            f"mock-{record_type}"
        ]


@patch("modules.dns_inspector.dns.resolver.Resolver")
def test_dns_empty_answer_returns_empty_list(resolver_class):
    resolver = resolver_class.return_value
    resolver.resolve.return_value = make_answer(None)

    result = inspect_dns("example.com")

    assert result["errors"] == {}

    for record_type in RECORD_TYPES:
        assert result["records"][record_type] == []


@patch("modules.dns_inspector.dns.resolver.Resolver")
def test_dns_nxdomain_is_recorded(resolver_class):
    resolver = resolver_class.return_value
    resolver.resolve.side_effect = dns.resolver.NXDOMAIN

    result = inspect_dns("missing.example")

    assert result["records"] == {}
    assert set(result["errors"]) == set(RECORD_TYPES)

    assert all(
        message == "Domain not found"
        for message in result["errors"].values()
    )


@patch("modules.dns_inspector.dns.resolver.Resolver")
def test_dns_timeout_is_recorded(resolver_class):
    resolver = resolver_class.return_value
    resolver.resolve.side_effect = dns.exception.Timeout

    result = inspect_dns("example.com")

    assert result["records"] == {}
    assert set(result["errors"]) == set(RECORD_TYPES)

    assert all(
        message == "DNS timeout"
        for message in result["errors"].values()
    )


@patch("modules.dns_inspector.dns.resolver.Resolver")
def test_dns_nameserver_error_is_recorded(resolver_class):
    resolver = resolver_class.return_value
    resolver.resolve.side_effect = dns.resolver.NoNameservers

    result = inspect_dns("example.com")

    assert result["records"] == {}
    assert set(result["errors"]) == set(RECORD_TYPES)

    assert all(
        message == "Nameserver unavailable"
        for message in result["errors"].values()
    )


@patch("modules.dns_inspector.dns.resolver.Resolver")
def test_dns_resolver_configuration(resolver_class):
    resolver = resolver_class.return_value
    resolver.resolve.return_value = make_answer(None)

    inspect_dns("example.com")

    resolver_class.assert_called_once_with(configure=False)

    assert resolver.nameservers == ["1.1.1.1", "8.8.8.8"]
    assert resolver.timeout == 3
    assert resolver.lifetime == 6
    assert resolver.resolve.call_count == len(RECORD_TYPES)

    for call in resolver.resolve.call_args_list:
        assert call.args[0] == "example.com"
        assert call.kwargs["raise_on_no_answer"] is False


def test_extract_registered_domain_from_subdomain():
    from modules.dns_inspector import extract_registered_domain

    assert extract_registered_domain("www.google.com") == "google.com"


def test_extract_registered_domain_with_multi_part_suffix():
    from modules.dns_inspector import extract_registered_domain

    assert extract_registered_domain("mail.google.co.uk") == "google.co.uk"


def test_extract_registered_domain_from_root_domain():
    from modules.dns_inspector import extract_registered_domain

    assert extract_registered_domain("google.com") == "google.com"


def test_extract_registered_domain_rejects_local_hostname():
    from modules.dns_inspector import extract_registered_domain

    assert extract_registered_domain("localhost") is None


@patch("modules.dns_inspector.dns.resolver.Resolver")
def test_dns_result_preserves_legacy_response_keys(resolver_class):
    resolver = resolver_class.return_value
    resolver.resolve.return_value = make_answer(None)

    result = inspect_dns("example.com")

    assert "records" in result
    assert "errors" in result


def test_registered_domain_is_identified():
    from modules.dns_inspector import extract_registered_domain

    assert extract_registered_domain("www.example.com") == "example.com"


@patch("modules.dns_inspector.dns.resolver.Resolver")
def test_dns_includes_hostname_and_registered_domain_sections(
    resolver_class,
):
    resolver = resolver_class.return_value

    def fake_resolve(host, record_type, **kwargs):
        return make_answer([f"{host}-{record_type}"])

    resolver.resolve.side_effect = fake_resolve

    result = inspect_dns("www.example.com")

    assert result["hostname_dns"]["domain"] == "www.example.com"
    assert result["registered_domain_dns"]["domain"] == "example.com"

    assert result["hostname_dns"]["records"]["A"] == [
        "www.example.com-A"
    ]

    assert result["registered_domain_dns"]["records"]["MX"] == [
        "example.com-MX"
    ]

    assert set(result["hostname_dns"]["record_status"]) == set(
        RECORD_TYPES
    )

    assert set(
        result["registered_domain_dns"]["record_status"]
    ) == {"MX", "NS", "TXT"}


@patch("modules.dns_inspector.dns.resolver.Resolver")
def test_dns_registered_domain_reuses_hostname_results(
    resolver_class,
):
    resolver = resolver_class.return_value

    def fake_resolve(host, record_type, **kwargs):
        return make_answer([f"{record_type}-value"])

    resolver.resolve.side_effect = fake_resolve

    result = inspect_dns("example.com")

    assert resolver.resolve.call_count == len(RECORD_TYPES)

    assert result["registered_domain_dns"]["records"]["MX"] == (
        result["hostname_dns"]["records"]["MX"]
    )


@patch("modules.dns_inspector.dns.resolver.Resolver")
def test_dns_record_status_distinguishes_found_and_no_records(
    resolver_class,
):
    resolver = resolver_class.return_value

    def fake_resolve(host, record_type, **kwargs):
        if record_type == "A":
            return make_answer(["192.0.2.1"])

        return make_answer(None)

    resolver.resolve.side_effect = fake_resolve

    result = inspect_dns("www.example.com")

    assert result["hostname_dns"]["record_status"]["A"] == "FOUND"
    assert result["hostname_dns"]["record_status"]["AAAA"] == (
        "NO_RECORDS"
    )


@patch("modules.dns_inspector.dns.resolver.Resolver")
def test_dns_record_status_reports_errors(resolver_class):
    resolver = resolver_class.return_value

    def fake_resolve(host, record_type, **kwargs):
        if record_type == "A":
            raise dns.exception.Timeout

        return make_answer(None)

    resolver.resolve.side_effect = fake_resolve

    result = inspect_dns("www.example.com")

    assert result["hostname_dns"]["record_status"]["A"] == "ERROR"
    assert "A" in result["hostname_dns"]["errors"]
