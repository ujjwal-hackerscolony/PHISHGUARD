import requests
import ipaddress
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()


def get_ip_intelligence(ip):

    try:
        address = ipaddress.ip_address(ip)

        if not address.is_global:
            console.print("[red]Public IP required.[/]")
            return None

        response = requests.get(
            f"https://ipwho.is/{ip}",
            timeout=10
        )

        response.raise_for_status()
        data = response.json()

        if not isinstance(data, dict):
            console.print("[red]Invalid IP intelligence response.[/]")
            return None

        if not data.get("success"):
            console.print("[red]IP lookup unavailable.[/]")
            return None

        table = Table(
            title="PHISHGUARD IP INTELLIGENCE",
            border_style="bright_green"
        )

        table.add_column("Parameter", style="cyan")
        table.add_column("Information", style="green")

        network = data.get("connection")
        if not isinstance(network, dict):
            network = {}

        timezone = data.get("timezone")
        if not isinstance(timezone, dict):
            timezone = {}

        results = [
            ("IP Address", data.get("ip")),
            ("Country", data.get("country")),
            ("Country Code", data.get("country_code")),
            ("Region", data.get("region")),
            ("City", data.get("city")),
            ("Postal Code", data.get("postal")),
            ("ISP", network.get("isp")),
            ("Organization", network.get("org")),
            ("ASN", network.get("asn")),
            ("Timezone", timezone.get("id")),
        ]

        for key, value in results:
            table.add_row(key, str(value or "Unavailable"))

        console.print(table)

        console.print(
            Panel(
                "[yellow]IP geolocation is approximate. "
                "It does not identify the website owner's location.[/]",
                title="INTELLIGENCE NOTICE"
            )
        )

        return data

    except requests.RequestException as error:
        console.print(f"[red]Network error: {error}[/]")
    except ValueError:
        console.print("[red]Invalid IP address.[/]")

    return None
