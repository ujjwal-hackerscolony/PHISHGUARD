
import socket
import ssl
import ipaddress
import requests
import urllib3
from urllib3 import HTTPConnectionPool, HTTPSConnectionPool

from urllib.parse import urlparse, urljoin
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from modules.ip_intel import get_ip_intelligence

console = Console()

USER_AGENT = "PHISHGUARD/1.0 Security Scanner"
TIMEOUT = 8


def resolve_domain(host):
    """Resolve hostname and reject non-public IP addresses."""
    try:
        results = socket.getaddrinfo(host, None)
        ips = sorted({item[4][0] for item in results})

        if not ips:
            raise ValueError("DNS resolution returned no IP addresses")

        for ip in ips:
            address = ipaddress.ip_address(ip)

            if not address.is_global:
                raise ValueError(
                    "Private, reserved, or non-public IP blocked"
                )

        return ips

    except socket.gaierror:
        raise ValueError("DNS resolution failed")


def validate_url(url):
    """Validate URL before performing read-only checks."""
    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty")

    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported")

    if not parsed.hostname:
        raise ValueError("Invalid hostname")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are blocked")

    expected_port = 443 if parsed.scheme == "https" else 80

    if parsed.port is not None and parsed.port != expected_port:
        raise ValueError(
            f"Port {parsed.port} does not match the "
            f"{parsed.scheme.upper()} scheme"
        )

    host = parsed.hostname.encode("idna").decode("ascii")

    if host.lower() == "localhost" or "." not in host:
        raise ValueError("Local or single-label hostnames are blocked")

    return url, parsed, host


def inspect_ssl(host, ip):
    """Inspect the HTTPS certificate using the resolved IP."""
    console.print("\n[bold cyan]SSL INSPECTION[/]")

    try:
        context = ssl.create_default_context()

        with socket.create_connection((ip, 443), timeout=TIMEOUT) as sock:
            with context.wrap_socket(
                sock,
                server_hostname=host
            ) as secure_sock:

                cert = secure_sock.getpeercert()

        console.print(
            Panel(
                "[green]Certificate validation successful[/]\n"
                f"Issuer: {cert.get('issuer')}\n"
                f"Valid until: {cert.get('notAfter')}",
                title="SSL STATUS",
                border_style="green"
            )
        )

    except (OSError, ssl.SSLError) as error:
        console.print(f"[yellow]SSL inspection unavailable: {error}[/]")


def inspect_http(url, validated_ips=None):
    """Inspect HTTP security headers using only validated public IPs."""
    console.print("\n[bold cyan]HTTP SECURITY ANALYSIS[/]")

    if not validated_ips:
        console.print(
            "[yellow]HTTP inspection unavailable: "
            "no validated public IP addresses.[/]"
        )
        return

    parsed = urlparse(url)
    host = parsed.hostname

    if parsed.scheme not in ("http", "https") or not host:
        console.print("[yellow]HTTP inspection unavailable: invalid URL.[/]")
        return

    host = host.encode("idna").decode("ascii")
    port = 443 if parsed.scheme == "https" else 80
    request_target = parsed.path or "/"

    if parsed.query:
        request_target += "?" + parsed.query

    headers = {
        "User-Agent": USER_AGENT,
        "Host": host,
    }

    last_error = None
    attempted = False

    for candidate in validated_ips:
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue

        if not address.is_global:
            continue

        attempted = True
        pool = None
        response = None

        try:
            if parsed.scheme == "https":
                pool = HTTPSConnectionPool(
                    str(address),
                    port=port,
                    assert_hostname=host,
                    server_hostname=host,
                    cert_reqs=ssl.CERT_REQUIRED,
                    ca_certs=requests.certs.where(),
                )
            else:
                pool = HTTPConnectionPool(
                    str(address),
                    port=port,
                )

            response = pool.urlopen(
                "HEAD",
                request_target,
                headers=headers,
                redirect=False,
                retries=False,
                timeout=TIMEOUT,
                preload_content=False,
            )

            response_headers = response.headers

            table = Table(title="HTTP SECURITY HEADERS")
            table.add_column("Parameter", style="cyan")
            table.add_column("Result", style="green")

            table.add_row("HTTP Status", str(response.status))

            security_headers = [
                "Strict-Transport-Security",
                "Content-Security-Policy",
                "X-Content-Type-Options",
                "X-Frame-Options",
                "Referrer-Policy"
            ]

            for header in security_headers:
                status = (
                    "Present"
                    if header in response_headers
                    else "Not observed"
                )
                table.add_row(header, status)

            location = response_headers.get("Location")

            if location:
                destination = urljoin(url, location)
                table.add_row("Redirect detected", "Yes")
                table.add_row("Redirect destination", destination)
                table.add_row("Redirect followed", "No")
            else:
                table.add_row("Redirect detected", "No")

            console.print(table)
            return

        except (
            urllib3.exceptions.HTTPError,
            OSError,
            ssl.SSLError
        ) as error:
            last_error = error

        finally:
            if response is not None:
                response.close()

            if pool is not None:
                pool.close()

    if last_error is not None:
        console.print(
            f"[yellow]HTTP inspection unavailable: {last_error}[/]"
        )
    elif not attempted:
        console.print(
             "[yellow]HTTP inspection unavailable: "
            "no valid public IP addresses.[/]"
        )


def scan_url(url):
    """Run a basic defensive URL security assessment."""
    try:
        url, parsed, host = validate_url(url)

        console.print(
            Panel(
                "[bold green]PHISHGUARD URL INTELLIGENCE[/]\n"
                "[white]UT CYBERLABS[/]",
                border_style="green"
            )
        )

        console.print(f"\n[cyan]Target:[/] {host}")

        ips = resolve_domain(host)

        table = Table(title="DNS / IP INTELLIGENCE")
        table.add_column("Parameter", style="cyan")
        table.add_column("Result", style="green")

        for ip in ips:
            table.add_row("Public IP", ip)

        console.print(table)

        # Automatic IP intelligence
        ipv4 = [
            ip for ip in ips
            if ipaddress.ip_address(ip).version == 4
        ]

        if ipv4:
            console.print("\n[bold cyan]DEEP IP ANALYSIS[/]")
            get_ip_intelligence(ipv4[0])
        else:
            console.print(
                "[yellow]No IPv4 address available for IP lookup.[/]"
            )

        # SSL inspection
        if parsed.scheme == "https":
            inspect_ssl(host, ips[0])
        else:
            console.print(
                "\n[yellow]HTTPS is not enabled for this URL.[/]"
            )

        # HTTP inspection
        inspect_http(url, ips)

        console.print(
            "\n[bold green]URL inspection completed.[/]"
        )

        console.print(
            "[yellow]Notice: This is a basic defensive assessment, "
            "not a guarantee that the website is safe.[/]"
        )

    except (ValueError, UnicodeError) as error:
        console.print(f"\n[red]Validation error: {error}[/]")

    except Exception as error:
        console.print(f"\n[red]Unexpected error: {error}[/]")
