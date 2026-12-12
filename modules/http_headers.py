import socket
import ssl
import ipaddress
import re

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy"
]

STATUS_LINE_PATTERN = re.compile(
    r"^HTTP/1\.[01] ([1-5][0-9]{2})(?:[ \t].*)?$"
)


def inspect_headers(hostname, validated_ips, https=True):
    port = 443 if https else 80
    context = ssl.create_default_context()

    try:
        response = None
        last_error = None

        for ip in validated_ips:
            address = ipaddress.ip_address(ip)

            if not address.is_global:
                continue

            try:
                with socket.create_connection(
                    (str(address), port),
                    timeout=5
                ) as sock:

                    if https:
                        sock = context.wrap_socket(
                            sock,
                            server_hostname=hostname
                        )

                    with sock:
                        sock.settimeout(5)

                        request = (
                            f"HEAD / HTTP/1.1\r\n"
                            f"Host: {hostname}\r\n"
                            f"User-Agent: PHISHGUARD/3.0\r\n"
                            f"Connection: close\r\n\r\n"
                        )

                        sock.sendall(request.encode("ascii"))
                        stream = sock.makefile("rb")

                        status_line = stream.readline(8192)

                        if not status_line:
                            raise ValueError(
                                "Empty HTTP response."
                            )

                        status = status_line.decode(
                            "iso-8859-1"
                        ).strip()

                        if not STATUS_LINE_PATTERN.fullmatch(status):
                            raise ValueError(
                                "Malformed HTTP status line."
                            )

                        header_values = {}
                        total_size = len(status_line)

                        while True:
                            line = stream.readline(8192)

                            if not line:
                                break

                            total_size += len(line)

                            if total_size > 65536:
                                raise ValueError(
                                    "Response headers too large."
                                )

                            if line in (b"\r\n", b"\n"):
                                break

                            decoded = line.decode(
                                "iso-8859-1"
                            ).strip()

                            if ":" in decoded:
                                key, value = decoded.split(":", 1)
                                key = key.strip().lower()
                                value = value.strip()

                                if key:
                                    header_values.setdefault(
                                        key, []
                                    ).append(value)

                headers = {
                    name: values[-1]
                    for name, values in header_values.items()
                }

                duplicate_headers = {
                    name: header_values[name.lower()]
                    for name in SECURITY_HEADERS
                    if len(
                        header_values.get(name.lower(), [])
                    ) > 1
                }

                conflicting_headers = [
                    name
                    for name, values in duplicate_headers.items()
                    if len(set(values)) > 1
                ]

                response = {
                    "status": "success",
                    "hostname": hostname,
                    "http_status": status,
                    "https": https,
                    "headers": {
                        name: headers.get(name.lower())
                        for name in SECURITY_HEADERS
                    },
                    "missing_headers": [
                        name for name in SECURITY_HEADERS
                        if name.lower() not in headers
                    ],
                    "duplicate_headers": duplicate_headers,
                    "conflicting_headers": conflicting_headers
                }

                break

            except (OSError, ssl.SSLError, ValueError) as error:
                last_error = str(error)

        if response is None:
            return {
                "status": "error",
                "message": last_error or "No usable public IP."
            }

        return response

    except (OSError, ssl.SSLError, ValueError) as error:
        return {
            "status": "error",
            "message": str(error)
        }
