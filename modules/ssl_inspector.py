import socket
import ssl
import ipaddress
from datetime import datetime, timezone


def inspect_ssl(hostname, validated_ips=None):
    try:
        if not hostname or not validated_ips:
            raise ValueError("Validated public IPs are required.")

        context = ssl.create_default_context()
        result = None
        last_error = None
        verification_error = None

        for ip in validated_ips:
            address = ipaddress.ip_address(ip)

            if not address.is_global:
                continue

            try:
                with socket.create_connection(
                    (str(address), 443),
                    timeout=5
                ) as sock:

                    with context.wrap_socket(
                        sock,
                        server_hostname=hostname
                    ) as secure_sock:

                        cert = secure_sock.getpeercert()
                        tls_version = secure_sock.version()
                        cipher_info = secure_sock.cipher()

                expiry_text = cert.get("notAfter")

                if not expiry_text:
                    raise ValueError("Certificate expiry unavailable.")

                expiry_date = datetime.strptime(
                    expiry_text,
                    "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)

                issuer = dict(
                    item[0] for item in cert.get("issuer", [])
                )

                subject = dict(
                    item[0] for item in cert.get("subject", [])
                )

                now = datetime.now(timezone.utc)
                days_left = (expiry_date - now).days

                result = {
                    "status": "success",
                    "hostname": hostname,
                    "issuer": issuer.get(
                        "organizationName", "Unknown"
                    ),
                    "subject": subject.get(
                        "commonName", "Unknown"
                    ),
                    "valid_until": expiry_date.isoformat(),
                    "days_remaining": days_left,
                    "certificate_valid": days_left >= 0,
                    "tls_version": tls_version,
                    "cipher": (
                        cipher_info[0]
                        if cipher_info else "Unknown"
                    )
                }

                break

            except ssl.SSLCertVerificationError as error:
                verification_error = str(error)
                last_error = str(error)

            except (OSError, ssl.SSLError, ValueError) as error:
                last_error = str(error)
                verification_error = None

        if result is None and verification_error:
            return {
                "status": "success",
                "hostname": hostname,
                "certificate_valid": False,
                "days_remaining": None,
                "validation_error": verification_error,
                "tls_version": None,
                "cipher": "Unknown"
            }

        if result is None:
            return {
                "status": "error",
                "message": last_error or "No usable public IP."
            }

        return result

    except (OSError, ssl.SSLError, ValueError) as error:
        return {
            "status": "error",
            "message": str(error)
        }
