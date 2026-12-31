from __future__ import annotations

import textwrap
import sys
from pathlib import Path

from .banner import banner
from .colour_design_system import C, color
from .helpers import pause
from .identity_constants import VERSION
from .takeover_signatures import TAKEOVER_BODY_HINTS

# ═══════════════════════════════════════════════════════════════
# HELP SCREEN
# ═══════════════════════════════════════════════════════════════


def show_help() -> None:
    banner()
    W = 70

    def ln_top():    print(color("╔" + "═" * (W - 2) + "╗", C.CYAN))
    def ln_bot():    print(color("╚" + "═" * (W - 2) + "╝", C.CYAN))
    def ln_sep():    print(color("╠" + "═" * (W - 2) + "╣", C.CYAN))
    def ln_mid():    print(color("║" + " " * (W - 2) + "║", C.CYAN))

    def ln_title(t: str):
        inner = f"  {t}"
        print(color("║", C.CYAN) +
              color(inner, C.BOLD + C.WHITE) +
              " " * (W - 2 - len(inner)) +
              color("║", C.CYAN))

    def ln_sec(t: str):
        inner = f"  ┌─ {t} "
        pad   = W - 2 - len(inner) - 1
        print(color("║", C.CYAN) +
              color(inner, C.YELLOW + C.BOLD) +
              color("─" * max(pad, 0) + " ", C.DIM + C.YELLOW) +
              color("║", C.CYAN))

    def ln_row(k: str, v: str, kw: int = 26):
        inner = f"  │  {k}" + " " * max(1, kw - len(k)) + v
        print(color("║", C.CYAN) +
              color(f"  │  {k}", C.CYAN) +
              " " * max(1, kw - len(k)) +
              color(v, C.WHITE) +
              " " * max(0, W - 2 - len(inner)) +
              color("║", C.CYAN))

    def ln_note(t: str, clr: str = None):
        inner = f"  │  {t}"
        print(color("║", C.CYAN) +
              color(inner, clr or C.DIM + C.WHITE) +
              " " * max(0, W - 2 - len(inner)) +
              color("║", C.CYAN))

    print()
    ln_top()
    ln_title(f"  OZone — Help & Usage Reference                  {VERSION}")
    ln_mid()

    ln_sep()
    ln_sec("DESCRIPTION")
    for t in [
        "OZone is a DNS enumeration and zone inspection tool for",
        "authorised security testing on Debian-based Linux systems.",
        "It covers the full DNS attack surface: records, zone",
        "transfers, subdomain brute-force, wildcard detection,",
        "subdomain takeover, DNSSEC, open resolvers, and email",
        "security (SPF/DMARC). The posture card grades one domain.",
    ]:
        ln_note(t)
    ln_mid()

    ln_sep()
    ln_sec("MENU OPTIONS")
    menu = [
        ("1  DNS Records",    "A,AAAA,NS,MX,TXT,SOA,CNAME + SPF/DMARC"),
        ("2  Security",       "Wildcard, DNSSEC, Open Resolver checks"),
        ("3  Zone Transfer",  "AXFR attempt on all authoritative NS"),
        ("4  Subdomains",     "Brute-force + IPv6 + takeover detection"),
        ("5  Reverse DNS",    "PTR lookups for IPs or CIDR ranges"),
        ("6  Full Scan",      "All modules in one comprehensive run"),
        ("7  Export Last",    "Save last scan to TXT + JSON"),
        ("8  Output Dir",     "Choose where to store reports"),
        ("9  Posture Card",   "Grade SPF, DMARC, DNSSEC, CAA, NS, AXFR"),
        ("H  Help",           "This screen"),
        ("X  Exit",           "Quit OZone"),
    ]
    for k, v in menu:
        ln_row(k, v)
    ln_mid()

    ln_sep()
    ln_sec("TAKEOVER SERVICES CHECKED")
    svcs = ", ".join(sorted(TAKEOVER_BODY_HINTS))
    for chunk in textwrap.wrap(svcs, 60):
        ln_note(chunk)
    ln_mid()

    ln_sep()
    ln_sec("EMAIL SECURITY CHECKS")
    for t in [
        "SPF   — parses v=spf1, detects +all / ?all / missing -all",
        "DMARC — checks policy strength (none/quarantine/reject),",
        "        missing rua reporting address",
    ]:
        ln_note(t)
    ln_mid()

    ln_sep()
    ln_sec("REQUIREMENTS")
    ln_row("Required", "pip install dnspython")
    ln_row("Optional", "pip install requests   (better takeover probes)")
    ln_mid()

    ln_sep()
    ln_sec("OUTPUT FORMATS")
    ln_row("TXT",  "Human-readable report")
    ln_row("JSON", "Structured machine-readable report")
    ln_row("HTML", "Page for the browser, with filter")
    ln_note("Filename: ozone_<domain>_<timestamp>.txt / .json / .html")
    ln_mid()

    ln_sep()
    ln_sec("EXAMPLES")
    _bin = Path(sys.argv[0]).stem if getattr(sys, "frozen", False) else f"python3 {Path(sys.argv[0]).name}"
    for ln in [
        f"Run tool:          {_bin}",
        "Posture card:      OZone --card example.com",
        "Records only:      OZone --records example.com",
        "Since last time:   OZone --card example.com --baseline old.json",
        "Two reports:       OZone --compare old.json new.json",
        "Quick records:     menu → 1 → example.com",
        "Full recon:        menu → 6 → target.com → wordlist.txt",
        "Reverse range:     menu → 5 → 192.168.1.0/24",
    ]:
        ln_note(ln, C.GREEN if ":" in ln[:20] else C.DIM + C.WHITE)
    ln_mid()
    ln_bot()
    print()
    pause()
