
from flask import Blueprint, request, jsonify
from urllib.parse import urlparse
import ipaddress
import socket
import re

from modules.dns_inspector import inspect_dns
from modules.ssl_inspector import inspect_ssl
from modules.http_headers import inspect_headers
from modules.risk_engine import (
    analyze_header_risk,
    analyze_overall_risk
)

api = Blueprint("api", __name__)


def validate_public_domain(url):
    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are supported.")

    if not parsed.hostname:
        raise ValueError("Invalid hostname.")

    if parsed.username or parsed.password:
        raise ValueError("URL credentials are blocked.")

    if parsed.port not in (None, 80, 443):
        raise ValueError("Non-standard ports are blocked.")

    host = parsed.hostname.encode("idna").decode("ascii").lower()
    host = host.rstrip(".")

    if host == "localhost" or "." not in host:
        raise ValueError("Public domains only.")

    if host.endswith((".local", ".internal", ".localhost", ".lan")):
        raise ValueError("Local domains are blocked.")

    try:
        ipaddress.ip_address(host)
        raise ValueError("IP address targets are not supported.")
    except ValueError as error:
        if str(error).startswith("IP address"):
            raise

    labels = host.split(".")

    if any(
        not label
        or len(label) > 63
        or not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
            label
        )
        for label in labels
    ):
        raise ValueError("Invalid domain format.")

    try:
        addresses = socket.getaddrinfo(
            host,
            None,
            type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise ValueError("Domain DNS resolution failed.")

    ips = sorted({item[4][0] for item in addresses})

    if not ips:
        raise ValueError("No public IP address found.")

    for ip in ips:
        if not ipaddress.ip_address(ip).is_global:
            raise ValueError("Non-public IP destination blocked.")

    return url, parsed, host, ips


def get_dns_inspection_status(dns_result):
    """
    Validate DNS V2 or legacy inspection results.

    NO_RECORDS is a valid completed DNS query.
    Missing, malformed, or failed checks produce a warning.
    """

    if not isinstance(dns_result, dict):
        return "Completed with warnings"

    required_hostname_types = ("A", "AAAA", "MX", "NS", "TXT")
    required_registered_types = ("MX", "NS", "TXT")

    def section_is_complete(section, required_types):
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

    # V2 schema: both inspection sections must be present and complete.
    if (
        "hostname_dns" in dns_result
        or "registered_domain_dns" in dns_result
    ):
        if not section_is_complete(
            dns_result.get("hostname_dns"),
            required_hostname_types,
        ):
            return "Completed with warnings"

        if not section_is_complete(
            dns_result.get("registered_domain_dns"),
            required_registered_types,
        ):
            return "Completed with warnings"

        legacy_errors = dns_result.get("errors", {})
        if not isinstance(legacy_errors, dict) or legacy_errors:
            return "Completed with warnings"

        return "Completed"

    # Legacy schema compatibility.
    records = dns_result.get("records")
    errors = dns_result.get("errors")

    if not isinstance(records, dict) or not isinstance(errors, dict):
        return "Completed with warnings"

    if errors:
        return "Completed with warnings"

    for record_type in required_hostname_types:
        if (
            record_type not in records
            or not isinstance(records[record_type], list)
        ):
            return "Completed with warnings"

    return "Completed"


@api.route("/api/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True) or {}
    url = str(data.get("url", "")).strip()

    try:
        url, parsed, host, ips = validate_public_domain(url)

        dns_result = inspect_dns(host)

        if parsed.scheme == "https":
            ssl_result = inspect_ssl(host, ips)
        else:
            ssl_result = {
                "status": "skipped",
                "message": "HTTPS is required for SSL inspection."
            }

        headers_result = inspect_headers(
            host,
            ips,
            https=(parsed.scheme == "https")
        )

        if headers_result.get("status") == "success":
            header_risk_result = analyze_header_risk(
                headers_result
            )
        else:
            header_risk_result = {
                "status": "skipped",
                "message": "HTTP header inspection failed."
            }

        # PHISHGUARD HYBRID RISK ASSESSMENT
        overall_risk_result = analyze_overall_risk(
            dns_data=dns_result,
            ssl_data=ssl_result,
            header_risk_data=header_risk_result
        )

        return jsonify({
            "status": "success",
            "mode": "UNIVERSAL PUBLIC DOMAIN LAB",
            "target": host,
            "url": url,
            "message": "Domain intelligence completed.",
            "ip_addresses": ips,
            "dns": dns_result,
            "ssl": ssl_result,
            "http_headers": headers_result,
            "header_risk": header_risk_result,
            "overall_risk": overall_risk_result,
            "checks": {
                "URL format": "Passed",
                "Public IP validation": "Passed",
                "Domain access": "Passed",
                "DNS inspection": get_dns_inspection_status(
                    dns_result
                ),
                "SSL inspection": (
                    "Completed" if ssl_result["status"] == "success"
                    else "Failed or skipped"
                ),
                "HTTP headers": (
                    "Completed" if headers_result["status"] == "success"
                    else "Failed"
                ),
                "Header risk analysis": (
                    "Completed" if header_risk_result["status"] == "success"
                    else "Skipped"
                )
            }
        })

    except (ValueError, UnicodeError) as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 400

    except Exception:
        return jsonify({
            "status": "error",
            "message": "Domain assessment failed."
        }), 500
