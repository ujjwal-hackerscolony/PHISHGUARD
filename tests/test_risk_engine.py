import pytest

from modules.risk_engine import (
    analyze_header_risk,
    analyze_overall_risk,
    HEADER_RULES,
)


def complete_headers():
    return {
        "status": "success",
        "https": True,
        "headers": {
            name: "configured"
            for name in HEADER_RULES
        },
        "missing_headers": []
    }


def valid_ssl():
    return {
        "status": "success",
        "certificate_valid": True,
        "days_remaining": 90,
        "tls_version": "TLSv1.3"
    }


def complete_dns():
    return {
        "records": {
            "A": ["1.2.3.4"],
            "AAAA": [],
            "MX": [],
            "NS": [],
            "TXT": []
        },
        "errors": {}
    }


def test_all_security_headers_present():
    result = analyze_header_risk(complete_headers())

    assert result["status"] == "success"
    assert result["score"] == 100
    assert result["risk_level"] == "LOW"
    assert result["present"] == 6
    assert result["missing"] == 0


def test_missing_security_header():
    data = complete_headers()
    data["headers"].pop("Content-Security-Policy")

    result = analyze_header_risk(data)

    assert result["missing"] == 1
    assert result["present"] == 5
    assert result["score"] == 75
    assert result["risk_level"] == "MEDIUM"


def test_hsts_not_applicable_without_https():
    data = complete_headers()
    data["https"] = False

    result = analyze_header_risk(data)

    assert result["not_applicable"] == 1
    assert result["score"] == 100


def test_expired_certificate_is_critical():
    ssl = valid_ssl()
    ssl["days_remaining"] = -1

    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=ssl,
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["security_score"] == 60
    assert result["risk_level"] == "CRITICAL"
    assert result["components"]["ssl"]["score"] == 0


def test_missing_ssl_produces_incomplete_assessment():
    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data={"status": "error"},
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["status"] == "partial"
    assert result["security_score"] == 100
    assert result["risk_level"] == "INCOMPLETE"
    assert result["unknown_components"] == 1


def test_valid_assessment():
    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=valid_ssl(),
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["status"] == "success"
    assert result["security_score"] == 100
    assert result["risk_level"] == "LOW"
    assert result["dns_scoring"] == "NOT_INCLUDED"
    assert result["assessment_coverage"] == 100

def test_certificate_expires_within_7_days():
    ssl = valid_ssl()
    ssl["days_remaining"] = 5

    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=ssl,
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["components"]["ssl"]["score"] == 30
    assert result["risk_level"] == "HIGH"


def test_certificate_expires_within_30_days():
    ssl = valid_ssl()
    ssl["days_remaining"] = 20

    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=ssl,
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["components"]["ssl"]["score"] == 60
    assert result["risk_level"] == "MEDIUM"


def test_obsolete_tls_protocol():
    ssl = valid_ssl()
    ssl["tls_version"] = "TLSv1.1"

    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=ssl,
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["components"]["ssl"]["score"] == 40
    assert result["risk_level"] == "HIGH"

def test_invalid_certificate_is_critical():
    ssl = valid_ssl()
    ssl["certificate_valid"] = False

    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=ssl,
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["risk_level"] == "CRITICAL"
    assert result["components"]["ssl"]["score"] == 0

    ssl_findings = [
        item for item in result["findings"]
        if item["source"] == "SSL"
    ]

    assert len(ssl_findings) == 1
    assert ssl_findings[0]["severity"] == "CRITICAL"

def test_complete_dns_assessment():
    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=valid_ssl(),
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["components"]["dns"]["status"] == "assessed"
    assert result["components"]["dns"]["included_in_score"] is False
    assert result["assessment_coverage"] == 100


def test_partial_dns_assessment():
    partial_dns = {
        "records": {
            "A": ["1.2.3.4"]
        },
        "errors": {
            "MX": "Timeout"
        }
    }

    result = analyze_overall_risk(
        dns_data=partial_dns,
        ssl_data=valid_ssl(),
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["components"]["dns"]["status"] == "partial"
    assert result["status"] == "partial"
    assert result["risk_level"] == "INCOMPLETE"
    assert result["assessment_coverage"] == 67


def test_dns_does_not_change_security_score():
    headers = analyze_header_risk(complete_headers())

    without_dns = analyze_overall_risk(
        dns_data={},
        ssl_data=valid_ssl(),
        header_risk_data=headers
    )

    with_dns = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=valid_ssl(),
        header_risk_data=headers
    )

    assert without_dns["security_score"] == with_dns["security_score"]
    assert with_dns["dns_scoring"] == "NOT_INCLUDED"



def test_ssl_verification_failure_is_critical():
    ssl = valid_ssl()
    ssl["certificate_valid"] = False
    ssl["validation_error"] = "Certificate verification failed"

    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=ssl,
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["risk_level"] == "CRITICAL"
    assert result["components"]["ssl"]["score"] == 0


def test_missing_ssl_expiry_is_not_assumed_valid():
    ssl = valid_ssl()
    ssl.pop("days_remaining")

    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=ssl,
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["components"]["ssl"]["score"] != 100


def test_expired_certificate_has_one_critical_finding():
    ssl = valid_ssl()
    ssl["days_remaining"] = -1
    ssl["certificate_valid"] = False

    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=ssl,
        header_risk_data=analyze_header_risk(complete_headers())
    )

    ssl_findings = [
        item for item in result["findings"]
        if item["source"] == "SSL"
    ]

    assert len(ssl_findings) == 1
    assert ssl_findings[0]["severity"] == "CRITICAL"



@pytest.mark.parametrize("days", [True, False])
def test_boolean_ssl_expiry_is_not_numeric(days):
    ssl = valid_ssl()
    ssl["days_remaining"] = days

    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=ssl,
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["components"]["ssl"]["status"] == "partial"
    assert result["components"]["ssl"]["score"] is None

    assert not any(
        item["title"].startswith("Certificate expires")
        for item in result["findings"]
    )

@pytest.mark.parametrize("validation", ["missing", None])
def test_missing_certificate_validation_is_not_assumed_valid(validation):
    ssl = valid_ssl()

    if validation == "missing":
        ssl.pop("certificate_valid")
    else:
        ssl["certificate_valid"] = None

    result = analyze_overall_risk(
        dns_data=complete_dns(),
        ssl_data=ssl,
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["components"]["ssl"]["status"] == "partial"
    assert result["components"]["ssl"]["score"] is None


def test_dns_null_record_values_are_not_complete():
    dns = {
        "records": {
            "A": None,
            "AAAA": None,
            "MX": None,
            "NS": None,
            "TXT": None
        },
        "errors": {}
    }

    result = analyze_overall_risk(dns_data=dns)

    assert result["components"]["dns"]["status"] == "partial"


def test_invalid_certificate_remains_critical_without_expiry():
    ssl = {
        "status": "success",
        "certificate_valid": False,
        "days_remaining": None
    }

    result = analyze_overall_risk(ssl_data=ssl)

    assert result["risk_level"] == "CRITICAL"
    assert result["highest_finding_severity"] == "CRITICAL"


def complete_v2_dns():
    def make_section(record_types):
        records = {name: [] for name in record_types}
        statuses = {name: "NO_RECORDS" for name in record_types}

        records["A"] = ["1.2.3.4"] if "A" in records else []
        if "A" in statuses:
            statuses["A"] = "FOUND"

        return {
            "records": records,
            "errors": {},
            "record_status": statuses
        }

    return {
        "records": {},
        "errors": {},
        "hostname_dns": make_section(
            ("A", "AAAA", "MX", "NS", "TXT")
        ),
        "registered_domain_dns": make_section(
            ("MX", "NS", "TXT")
        )
    }


def test_complete_v2_dns_assessment():
    result = analyze_overall_risk(
        dns_data=complete_v2_dns(),
        ssl_data=valid_ssl(),
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["components"]["dns"]["status"] == "assessed"
    assert result["components"]["dns"]["included_in_score"] is False
    assert result["assessment_coverage"] == 100


def test_partial_v2_dns_assessment():
    dns = complete_v2_dns()
    dns["hostname_dns"]["errors"]["MX"] = "DNS timeout"
    dns["hostname_dns"]["record_status"]["MX"] = "ERROR"

    result = analyze_overall_risk(
        dns_data=dns,
        ssl_data=valid_ssl(),
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["components"]["dns"]["status"] == "partial"
    assert result["status"] == "partial"
    assert result["assessment_coverage"] == 67
    assert any(
        item["source"] == "DNS"
        and item["impact"] == "DNS timeout"
        for item in result["findings"]
    )


def test_v2_dns_missing_registered_section_is_partial():
    dns = complete_v2_dns()
    dns["registered_domain_dns"] = None

    result = analyze_overall_risk(
        dns_data=dns,
        ssl_data=valid_ssl(),
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["components"]["dns"]["status"] == "partial"


def test_malformed_v2_dns_is_unknown():
    dns = {
        "hostname_dns": {},
        "registered_domain_dns": None
    }

    result = analyze_overall_risk(
        dns_data=dns,
        ssl_data=valid_ssl(),
        header_risk_data=analyze_header_risk(complete_headers())
    )

    assert result["components"]["dns"]["status"] == "unknown"
