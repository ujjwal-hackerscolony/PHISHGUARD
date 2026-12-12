import dns.resolver
import dns.exception
import tldextract


RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT"]

REGISTERED_DOMAIN_RECORD_TYPES = ["MX", "NS", "TXT"]


_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=()
)


def extract_registered_domain(host):
    if not isinstance(host, str):
        return None

    try:
        host = host.strip().rstrip(".").encode(
            "idna"
        ).decode("ascii").lower()

    except UnicodeError:
        return None

    if not host:
        return None

    result = _TLD_EXTRACTOR(host)

    return result.top_domain_under_public_suffix or None


def create_resolver():
    """Create a DNS resolver with configured public DNS servers."""

    resolver = dns.resolver.Resolver(configure=False)

    resolver.nameservers = [
        "1.1.1.1",
        "8.8.8.8"
    ]

    resolver.timeout = 3
    resolver.lifetime = 6

    return resolver


def inspect_dns_records(resolver, domain, record_types):
    """Inspect DNS records and report individual record statuses."""

    records = {}
    errors = {}
    record_status = {}

    for record_type in record_types:

        try:
            answer = resolver.resolve(
                domain,
                record_type,
                raise_on_no_answer=False
            )

            if answer.rrset is None:
                records[record_type] = []
                record_status[record_type] = "NO_RECORDS"

            else:
                values = [
                    str(record) for record in answer
                ]

                records[record_type] = values

                record_status[record_type] = (
                    "FOUND" if values else "NO_RECORDS"
                )

        except dns.resolver.NXDOMAIN:
            errors[record_type] = "Domain not found"
            record_status[record_type] = "ERROR"

        except dns.resolver.NoNameservers:
            errors[record_type] = "Nameserver unavailable"
            record_status[record_type] = "ERROR"

        except dns.exception.Timeout:
            errors[record_type] = "DNS timeout"
            record_status[record_type] = "ERROR"

        except dns.exception.DNSException as error:
            errors[record_type] = str(error)
            record_status[record_type] = "ERROR"

    return {
        "domain": domain,
        "records": records,
        "errors": errors,
        "record_status": record_status
    }


def inspect_dns(host):
    """
    Inspect hostname DNS and registered-domain DNS.

    Legacy response keys are preserved for compatibility.
    """

    resolver = create_resolver()

    # 1. Inspect the complete hostname.
    hostname_result = inspect_dns_records(
        resolver,
        host,
        RECORD_TYPES
    )

    # 2. Identify the registered/root domain.
    registered_domain = extract_registered_domain(host)

    registered_domain_result = None

    if registered_domain:

        if registered_domain.lower() == host.strip().rstrip(".").lower():

            # Avoid duplicate DNS queries when both domains are same.
            registered_domain_result = {
                "domain": registered_domain,
                "records": {
                    record_type: hostname_result["records"].get(
                        record_type, []
                    )
                    for record_type in REGISTERED_DOMAIN_RECORD_TYPES
                    if record_type in hostname_result["records"]
                },
                "errors": {
                    record_type: hostname_result["errors"][record_type]
                    for record_type in REGISTERED_DOMAIN_RECORD_TYPES
                    if record_type in hostname_result["errors"]
                },
                "record_status": {
                    record_type: hostname_result["record_status"].get(
                        record_type
                    )
                    for record_type in REGISTERED_DOMAIN_RECORD_TYPES
                    if record_type in hostname_result["record_status"]
                }
            }

        else:

            # Inspect MX, NS and TXT on the registered domain.
            registered_domain_result = inspect_dns_records(
                resolver,
                registered_domain,
                REGISTERED_DOMAIN_RECORD_TYPES
            )

    # 3. Return both new sections and legacy keys.
    return {
        "records": hostname_result["records"],
        "errors": hostname_result["errors"],

        "hostname_dns": hostname_result,

        "registered_domain_dns": registered_domain_result
    }
