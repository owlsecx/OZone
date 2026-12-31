from __future__ import annotations

from .action_compare import action_compare
import sys
import time

from .action_bruteforce import action_bruteforce
from .action_card import action_card
from .action_export import action_export_last
from .action_fullscan import action_full_scan
from .action_outputdir import action_output_dir
from .action_records import action_records
from .action_reverse import action_reverse
from .action_security import action_security
from .action_zone import action_zone_transfer
from .banner import banner
from .colour_design_system import C, clear, color
from .display_helpers import _warn
from .help_screen import show_help
from .helpers import SEP
from .optional_deps import HAVE_DNS, HAVE_REQUESTS
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# MAIN MENU
# ═══════════════════════════════════════════════════════════════


def main_menu() -> None:
    while True:
        banner()

        dns_st = (color("  dnspython OK", C.GREEN)
                  if HAVE_DNS
                  else color(
                      "  dnspython MISSING — pip install dnspython",
                      C.RED + C.BOLD))
        req_st = (color("  requests OK", C.GREEN)
                  if HAVE_REQUESTS
                  else color("  requests optional", C.DIM))
        out_st = color(f"  output → {state._output_dir}", C.DIM)

        print(color("  Status:", C.DIM) + dns_st + req_st)
        print(color("  " + out_st, C.DIM))
        print()

        items = [
            ("1", "DNS Records",    "all record types + SPF / DMARC"),
            ("2", "Security",       "wildcard, DNSSEC, open resolver"),
            ("3", "Zone Transfer",  "AXFR attempt on all NS servers"),
            ("4", "Subdomains",     "brute-force + IPv6 + takeover"),
            ("5", "Reverse DNS",    "PTR lookups for IPs or CIDR"),
            ("6", "Full Scan",      "all modules in one run"),
            ("7", "Export Last",    "save last scan to TXT, JSON, HTML"),
            ("8", "Output Dir",     "choose report storage directory"),
            ("9", "Posture Card",   "grade SPF, DMARC, DNSSEC, CAA, NS, AXFR"),
            ("C", "Compare",        "changes between two JSON reports"),
        ]
        for key, name, desc in items:
            print(f"  {color(f'[{key}]', C.GREEN)}  "
                  f"{color(name, C.WHITE):<22}"
                  f"  {color('─ ' + desc, C.DIM)}")

        print()
        print(f"  {color('[H]', C.YELLOW)}  {color('Help', C.YELLOW):<22}"
              f"  {color('[X]', C.RED)}  {color('Exit', C.RED)}")
        print()
        print(SEP)

        try:
            choice = input(color("  [»] Select: ", C.CYAN)).strip().upper()
        except (EOFError, KeyboardInterrupt):
            choice = "X"

        dispatch = {
            "1": action_records,
            "2": action_security,
            "3": action_zone_transfer,
            "4": action_bruteforce,
            "5": action_reverse,
            "6": action_full_scan,
            "7": action_export_last,
            "8": action_output_dir,
            "9": action_card,
            "C": action_compare,
            "H": show_help,
        }

        if choice in dispatch:
            try:
                dispatch[choice]()
            except KeyboardInterrupt:
                print()
                _warn("Cancelled")
                time.sleep(0.8)
        elif choice in ("X", "Q", "0", "EXIT", "QUIT"):
            clear()
            print(color("\n  [✔] OZone closed cleanly  ·  owlsec.org  🦉\n",
                        C.CYAN))
            sys.exit(0)
        else:
            _warn("Invalid choice.")
            time.sleep(0.5)
