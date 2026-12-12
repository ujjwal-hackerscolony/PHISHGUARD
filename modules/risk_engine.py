
import math

HEADER_RULES = {
    "Content-Security-Policy": {
        "weight": 25,
        "missing_risk": "HIGH",
        "impact": "Helps reduce cross-site scripting and content injection risks.",
        "recommendation": "Configure a restrictive Content-Security-Policy."
    },
    "Strict-Transport-Security": {
        "weight": 20,
        "missing_risk": "MEDIUM",
        "impact": "Helps enforce HTTPS connections.",
        "recommendation": "Configure HSTS with an appropriate max-age."
    },
    "X-Content-Type-Options": {
        "weight": 15,
        "missing_risk": "MEDIUM",
        "impact": "Helps prevent MIME type sniffing.",
        "recommendation": "Set X-Content-Type-Options: nosniff."
    },
    "X-Frame-Options": {
        "weight": 15,
        "missing_risk": "MEDIUM",
        "impact": "Helps protect against clickjacking.",
        "recommendation": "Use SAMEORIGIN or DENY as appropriate."
    },
    "Referrer-Policy": {
        "weight": 10,
        "missing_risk": "LOW",
        "impact": "Controls referrer information shared with other origins.",
        "recommendation": "Configure an appropriate Referrer-Policy."
    },
    "Permissions-Policy": {
        "weight": 15,
        "missing_risk": "LOW",
        "impact": "Controls access to browser features.",
        "recommendation": "Restrict unnecessary browser capabilities."
    }
}


def analyze_header_risk(http_data):

    http_data = http_data or {}

    headers = http_data.get("headers") or {}
    missing = http_data.get("missing_headers") or []

    normalized = {
        str(k).lower(): v
        for k, v in headers.items()
    }

    missing_set = {
        str(x).lower() for x in missing
    }

    https = http_data.get("https", True)

    results = []
    earned = 0
    applicable_weight = 0

    for name, rule in HEADER_RULES.items():

        value = normalized.get(name.lower())

        is_missing = (
            name.lower() in missing_set
            or value is None
            or str(value).strip().lower()
            in ("", "not observed", "missing", "none")
        )

        if name == "Strict-Transport-Security" and not https:
            results.append({
                "header": name,
                "status": "NOT_APPLICABLE",
                "risk": "INFO",
                "impact": "HTTPS is not being used."
            })
            continue

        applicable_weight += rule["weight"]

        if is_missing:
            results.append({
                "header": name,
                "status": "MISSING",
                "risk": rule["missing_risk"],
                "value": None,
                "weight": rule["weight"],
                "impact": rule["impact"],
                "recommendation": rule["recommendation"]
            })

        else:
            earned += rule["weight"]

            results.append({
                "header": name,
                "status": "PRESENT",
                "risk": "LOW",
                "value": str(value),
                "weight": rule["weight"],
                "impact": "Header detected. Directive quality is not fully validated."
            })

    score = (
        round((earned / applicable_weight) * 100)
        if applicable_weight else 0
    )

    if score >= 85:
        level = "LOW"
    elif score >= 60:
        level = "MEDIUM"
    else:
        level = "HIGH"

    return {
        "status": "success",
        "score": score,
        "risk_level": level,
        "total_headers": len(HEADER_RULES),
        "present": sum(
            x["status"] == "PRESENT" for x in results
        ),
        "missing": sum(
            x["status"] == "MISSING" for x in results
        ),
        "not_applicable": sum(
            x["status"] == "NOT_APPLICABLE" for x in results
        ),
        "results": results
    }


def analyze_overall_risk(dns_data=None, ssl_data=None, header_risk_data=None):
    """
    Hybrid security assessment.
    Security score: 0-100 (higher is better).
    DNS findings are informational until dedicated DNS controls exist.
    """

    findings = []
    components = {}

    weights = {
        "http_headers": 60,
        "ssl": 40
    }

    severity_order = {
        "INFORMATIONAL": 0,
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4
    }

    # HTTP security header assessment
    header_risk_data = header_risk_data or {}

    if header_risk_data.get("status") == "success":
        header_score = max(
            0, min(100, int(header_risk_data.get("score", 0)))
        )

        components["http_headers"] = {
            "status": "assessed",
            "score": header_score,
            "weight": weights["http_headers"]
        }

        for item in header_risk_data.get("results", []):
            if item.get("status") != "MISSING":
                continue

            severity = str(item.get("risk", "MEDIUM")).upper()

            if severity not in severity_order:
                severity = "MEDIUM"

            findings.append({
                "source": "HTTP_HEADERS",
                "title": "Missing " + str(item.get("header", "security header")),
                "severity": severity,
                "impact": item.get("impact", "Security header not observed."),
                "recommendation": item.get(
                    "recommendation",
                    "Review the security header configuration."
                )
            })

    else:
        components["http_headers"] = {
            "status": "unknown",
            "score": None,
            "weight": None
        }

    # SSL certificate and TLS assessment
    ssl_data = ssl_data or {}

    if ssl_data.get("status") == "success":
        ssl_score = 100

        days = ssl_data.get("days_remaining")

        expiry_available = (
            isinstance(days, (int, float))
            and not isinstance(days, bool)
            and math.isfinite(days)
        )

        certificate_validation_available = isinstance(
            ssl_data.get("certificate_valid"), bool
        )

        is_expired = expiry_available and days < 0

        if ssl_data.get("certificate_valid") is False:
            ssl_score = 0

            if not is_expired:
                findings.append({
                    "source": "SSL",
                    "title": "Certificate is invalid",
                    "severity": "CRITICAL",
                    "impact": "The certificate validation check did not pass.",
                    "recommendation": "Investigate and correct the certificate configuration."
                })

        if expiry_available:
            if days < 0:
                ssl_score = 0

                findings.append({
                    "source": "SSL",
                    "title": "SSL certificate has expired",
                    "severity": "CRITICAL",
                    "impact": "The certificate expiry date has passed.",
                    "recommendation": "Renew the certificate and verify its validity."
                })
            elif days <= 7:
                ssl_score = min(ssl_score, 30)
                findings.append({
                    "source": "SSL",
                    "title": "Certificate expires within 7 days",
                    "severity": "HIGH",
                    "impact": "The certificate is close to its expiry date.",
                    "recommendation": "Renew the certificate promptly."
                })
            elif days <= 30:
                ssl_score = min(ssl_score, 60)
                findings.append({
                    "source": "SSL",
                    "title": "Certificate expires within 30 days",
                    "severity": "MEDIUM",
                    "impact": "Certificate renewal will be needed soon.",
                    "recommendation": "Plan certificate renewal."
                })

        tls_version = str(ssl_data.get("tls_version", "")).upper()

        if tls_version in ("TLSV1", "TLSV1.0", "TLSV1.1"):
            ssl_score = min(ssl_score, 40)

            findings.append({
                "source": "SSL",
                "title": "Obsolete TLS protocol detected",
                "severity": "HIGH",
                "impact": "An outdated TLS protocol was negotiated.",
                "recommendation": "Configure TLS 1.2 or TLS 1.3."
            })

        if expiry_available and certificate_validation_available:
            components["ssl"] = {
                "status": "assessed",
                "score": ssl_score,
                "weight": weights["ssl"]
            }
        else:
            if not expiry_available:
                findings.append({
                    "source": "SSL",
                    "title": "Certificate expiry information unavailable",
                    "severity": "INFORMATIONAL",
                    "impact": "Certificate expiry could not be assessed.",
                    "recommendation": "Verify certificate expiry information."
                })

            if not certificate_validation_available:
                findings.append({
                    "source": "SSL",
                    "title": "Certificate validation information unavailable",
                    "severity": "INFORMATIONAL",
                    "impact": "Certificate verification status could not be confirmed.",
                    "recommendation": "Verify the certificate validation result before treating the connection as trusted."
                })

            components["ssl"] = {
                "status": "partial",
                "score": None,
                "weight": None
            }

    else:
        components["ssl"] = {
            "status": "unknown",
            "score": None,
            "weight": None
        }

    # DNS findings: informational only for this version
    dns_data = dns_data if isinstance(dns_data, dict) else {}

    hostname_types = ("A", "AAAA", "MX", "NS", "TXT")
    registered_types = ("MX", "NS", "TXT")

    def dns_section_complete(section, required_types):
        if not isinstance(section, dict):
            return False

        records = section.get("records")
        errors = section.get("errors")
        statuses = section.get("record_status")

        if not all(isinstance(value, dict) for value in (
            records, errors, statuses
        )):
            return False

        if errors:
            return False

        for record_type in required_types:
            if record_type not in records:
                return False

            if not isinstance(records[record_type], list):
                return False

            if statuses.get(record_type) not in ("FOUND", "NO_RECORDS"):
                return False

        return True

    is_v2 = (
        "hostname_dns" in dns_data
        or "registered_domain_dns" in dns_data
    )

    if is_v2:
        hostname_dns = dns_data.get("hostname_dns")
        registered_dns = dns_data.get("registered_domain_dns")

        dns_complete = (
            dns_section_complete(hostname_dns, hostname_types)
            and dns_section_complete(registered_dns, registered_types)
            and isinstance(dns_data.get("errors", {}), dict)
            and not dns_data.get("errors", {})
        )

        usable_sections = any(
            isinstance(section, dict)
            and any(key in section for key in (
                "records", "errors", "record_status"
            ))
            for section in (hostname_dns, registered_dns)
        )

        dns_errors_to_report = []

        for section_name, section in (
            ("hostname_dns", hostname_dns),
            ("registered_domain_dns", registered_dns),
        ):
            if isinstance(section, dict):
                errors = section.get("errors")
                if isinstance(errors, dict):
                    dns_errors_to_report.extend(
                        (section_name, record_type, error)
                        for record_type, error in errors.items()
                    )

    else:
        dns_records = dns_data.get("records")
        dns_errors = dns_data.get("errors")

        legacy_valid = (
            isinstance(dns_records, dict)
            and isinstance(dns_errors, dict)
        )

        dns_complete = (
            legacy_valid
            and all(
                record_type in dns_records
                and isinstance(dns_records[record_type], list)
                for record_type in hostname_types
            )
            and not dns_errors
        )

        usable_sections = legacy_valid and bool(
            dns_records or dns_errors
        )

        dns_errors_to_report = [
            ("DNS", record_type, error)
            for record_type, error in (
                dns_errors.items() if isinstance(dns_errors, dict) else []
            )
        ]

    dns_status = (
        "assessed" if dns_complete
        else "partial" if usable_sections
        else "unknown"
    )

    components["dns"] = {
        "status": dns_status,
        "score": None,
        "weight": None,
        "included_in_score": False
    }

    for section_name, record_type, error in dns_errors_to_report:
        title_prefix = (
            "" if section_name == "DNS"
            else section_name + " "
        )

        findings.append({
            "source": "DNS",
            "title": (
                title_prefix + str(record_type)
                + " inspection unavailable"
            ),
            "severity": "INFORMATIONAL",
            "impact": str(error),
            "recommendation": (
                "Review DNS availability if this record is required."
            )
        })

    # Only numeric, weighted components contribute to security score.
    score_available = [
        (name, item)
        for name, item in components.items()
        if (
            item["status"] == "assessed"
            and isinstance(item.get("score"), (int, float))
            and isinstance(item.get("weight"), (int, float))
            and item["weight"] > 0
        )
    ]

    assessed_count = sum(
        item["status"] == "assessed"
        for item in components.values()
    )

    partial_count = sum(
        item["status"] == "partial"
        for item in components.values()
    )

    unknown_count = sum(
        item["status"] == "unknown"
        for item in components.values()
    )

    total_weight = sum(
        item["weight"] for _, item in score_available
    )

    security_score = (
        round(
            sum(
                item["score"] * item["weight"]
                for _, item in score_available
            ) / total_weight
        )
        if total_weight else None
    )

    # Score-based risk level
    if security_score is None:
        score_level = "UNKNOWN"
    elif security_score >= 85:
        score_level = "LOW"
    elif security_score >= 70:
        score_level = "MEDIUM"
    elif security_score >= 40:
        score_level = "HIGH"
    else:
        score_level = "CRITICAL"

    # Severity-based escalation
    highest_severity = max(
        (item["severity"] for item in findings),
        key=lambda level: severity_order[level],
        default="INFORMATIONAL"
    )

    if security_score is None:
        overall_level = (
            "CRITICAL"
            if highest_severity == "CRITICAL"
            else "UNKNOWN"
        )
    else:
        overall_level = max(
            [score_level, highest_severity],
            key=lambda level: severity_order.get(level, -1)
        )

    # Do not present an incomplete assessment as LOW or MEDIUM risk.
    if (
        (unknown_count > 0 or partial_count > 0)
        and overall_level in ("LOW", "MEDIUM")
    ):
        overall_level = "INCOMPLETE"

    return {
        "status": (
            "success"
            if unknown_count == 0 and partial_count == 0
            else "partial"
        ),
        "model": "HYBRID",
        "security_score": security_score,
        "risk_level": overall_level,
        "score_risk_level": score_level,
        "highest_finding_severity": highest_severity,
        "components": components,
        "dns_scoring": "NOT_INCLUDED",
        "assessed_components": assessed_count,
        "partial_components": partial_count,
        "unknown_components": unknown_count,
        "total_components": len(components),
        "scored_components": len(score_available),
        "assessment_coverage": (
            round((assessed_count / len(components)) * 100)
            if components else None
        ),
        "total_findings": len(findings),
        "findings": findings
    }
