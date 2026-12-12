from __future__ import annotations

import argparse
import os
from typing import List, Optional

from .action_card import run_card, run_records
from .colour_design_system import C, color
from .identity_constants import VERSION
from .main_menu import main_menu
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OZone",
        description="DNS enumeration and zone inspector",
    )
    parser.add_argument(
        "--version", action="store_true",
        help="Print the version and exit")
    parser.add_argument(
        "--card", metavar="DOMAIN",
        help="Grade DNS posture for one domain")
    parser.add_argument(
        "--records", metavar="DOMAIN",
        help="Resolve DNS records for one domain")
    parser.add_argument(
        "-o", "--output", metavar="DIR",
        help="Directory for the report files")
    args = parser.parse_args(argv)
    if args.version:
        print(f"OZone {VERSION}")
        return 0
    if args.output:
        state._output_dir = os.path.expanduser(args.output)
    if args.card:
        code = run_card(args.card, save=True)
        if args.records and code == 0:
            return run_records(args.records, save=True)
        return code
    if args.records:
        return run_records(args.records, save=True)
    try:
        main_menu()
    except EOFError:
        print(color("\n\n  [✔] Goodbye! — owlsec.org\n", C.GREEN))
    return 0
