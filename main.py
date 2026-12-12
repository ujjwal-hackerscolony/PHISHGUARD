
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box
from rich.text import Text
import os
import time

from modules.url_scanner import scan_url
from modules.ip_intel import get_ip_intelligence

console = Console()

GREEN = "bright_green"
CYAN = "bright_cyan"


def banner():
    os.system("clear")

    logo = r"""
 ____  _   _ ___ ____  _   _  ____ _   _   _    ____  ____
|  _ \| | | |_ _/ ___|| | | |/ ___| | | | / \  |  _ \|  _ \
| |_) | |_| || |\___ \| |_| | |  _| | | |/ _ \ | |_) | | | |
|  __/|  _  || | ___) |  _  | |_| | |_| / ___ \|  _ <| |_| |
|_|   |_| |_|___|____/|_| |_|\____|\___/_/   \_\_| \_\____/
"""

    console.print(
        Panel(
            Text(logo, style=GREEN),
            subtitle="[cyan]UT CYBERLABS[/cyan]",
            border_style=GREEN,
            box=box.DOUBLE
        )
    )

    console.print(
        "[bold bright_cyan]PHISHGUARD[/] "
        "[green]Website Security Assessment Tool[/]"
    )

    console.print("[dim]Version 1.1 | Android Termux[/dim]\n")


def menu():
    table = Table(
        title="MAIN CONTROL PANEL",
        box=box.ROUNDED,
        border_style=CYAN
    )

    table.add_column("ID", style=GREEN)
    table.add_column("MODULE", style="white")
    table.add_column("STATUS", style=GREEN)

    modules = [
        ("01", "URL Security Scanner", "READY"),
        ("02", "IP Intelligence", "READY"),
        ("03", "DNS Analyzer", "DEVELOPMENT"),
        ("04", "SSL Inspector", "DEVELOPMENT"),
        ("05", "Phishing Detection", "DEVELOPMENT"),
        ("06", "Security Reports", "DEVELOPMENT"),
        ("07", "Web Dashboard", "COMING SOON"),
    ]

    for item in modules:
        table.add_row(*item)

    console.print(table)
    console.print("\n[bold cyan]0.[/] Exit")


def url_scanner_menu():
    console.print(
        Panel(
            "[bold green]URL SECURITY SCANNER[/]\n"
            "Read-only public website assessment",
            border_style=GREEN
        )
    )

    url = console.input(
        "\n[bold cyan]Enter website URL >> [/]"
    ).strip()

    if not url:
        console.print("[red]URL cannot be empty.[/]")
        return

    scan_url(url)


def ip_intelligence_menu():
    console.print(
        Panel(
            "[bold green]IP INTELLIGENCE[/]\n"
            "Public IP information lookup",
            border_style=GREEN
        )
    )

    ip = console.input(
        "\n[bold cyan]Enter public IP >> [/]"
    ).strip()

    if not ip:
        console.print("[red]IP cannot be empty.[/]")
        return

    get_ip_intelligence(ip)


def main():
    while True:
        banner()
        menu()

        choice = console.input(
            "\n[bold green]PHISHGUARD[/] [cyan]>> [/]"
        ).strip()

        try:
            if choice == "0":
                console.print(
                    "\n[bold green]PHISHGUARD session closed.[/]"
                )
                break

            elif choice == "1":
                url_scanner_menu()

            elif choice == "2":
                ip_intelligence_menu()

            elif choice in ["3", "4", "5", "6", "7"]:
                console.print(
                    "\n[yellow]This module is under development.[/]"
                )

        except KeyboardInterrupt:
            console.print(
                "\n[yellow]Operation cancelled by user.[/]"
            )

        except Exception as error:
            console.print(
                f"\n[red]Module error: {error}[/]"
            )

        if choice != "0":
            console.input("\n[dim]Press Enter to return to menu...[/]")


if __name__ == "__main__":
    main()
