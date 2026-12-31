from __future__ import annotations

import threading
import sys
import signal
import atexit
import argparse
import os
from typing import List, Optional

from .action_card import run_card, run_records
from .colour_design_system import C, color
from .identity_constants import VERSION
from .compare import compare_results, load_report, print_changes, save_changes
from .display_helpers import _err
from .engine import OZoneEngine
from .main_menu import main_menu
from .session_state import _engine
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


def single_interrupt() -> None:
    """Make one Ctrl+C count once.

    A packaged program receives it twice, and the second one would break off
    the clean-up that the first one started."""
    armed = True

    def rearm():
        nonlocal armed
        armed = True

    def handler(signum, frame):
        nonlocal armed
        if not armed:           # the second one arrives while the first is raised
            return
        armed = False
        timer = threading.Timer(0.7, rearm)
        timer.daemon = True
        timer.start()
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, handler)
    atexit.register(signal.signal, signal.SIGINT, signal.SIG_IGN)


def run_compare(old: str, new: str) -> int:
    try:
        later = load_report(new)
        rows = compare_results(load_report(old), later)
    except ValueError as exc:
        _err(str(exc))
        return 1
    print_changes(rows)
    if state._save_changes and not save_changes(later["target"], rows, state._output_dir):
        return 1
    return 3 if rows else 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OZone",
        description="DNS enumeration and zone inspector",
        epilog="Exit codes: 0 done, 1 error, 2 wrong use, 3 the comparison found changes, "
               "130 interrupted. Without options the menu opens.",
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
    parser.add_argument(
        "--dns", metavar="IP[,IP]",
        help="DNS servers to ask instead of " + ", ".join(OZoneEngine.DNS_SERVERS))
    parser.add_argument(
        "--baseline", metavar="FILE",
        help="Compare the scan with an earlier JSON report")
    parser.add_argument(
        "--compare", nargs=2, metavar=("OLD", "NEW"),
        help="Compare two JSON reports")
    args = parser.parse_args(argv)
    if args.version:
        print(f"OZone {VERSION}")
        return 0
    if args.output:
        state._output_dir = os.path.expanduser(args.output)
        state._save_changes = True
    if args.dns:
        try:
            _engine.set_dns_servers([s.strip() for s in args.dns.split(",") if s.strip()])
        except ValueError as exc:
            parser.error(f"--dns: {exc}")
    if args.baseline and not (args.card or args.records):
        parser.error("--baseline needs --card or --records")
    if args.compare:
        if args.card or args.records:
            parser.error("--compare works on two saved reports, without a scan")
        return run_compare(*args.compare)
    codes = []
    if args.card:
        codes.append(run_card(args.card, True, args.baseline or ""))
    if args.records and codes in ([], [0], [3]):
        codes.append(run_records(args.records, True, args.baseline or ""))
    if codes:
        return next((c for c in codes if c in (1, 2)), max(codes))
    try:
        main_menu()
    except EOFError:
        print(color("\n\n  [✔] Goodbye! — owlsec.org\n", C.GREEN))
    return 0


def main_guard() -> None:
    single_interrupt()
    try:
        code = main()
    except KeyboardInterrupt:
        print()
        code = 130
    except SystemExit as exc:
        code = exc.code or 0
    if _engine.cancelled:       # questions still under way are not waited for
        sys.stdout.flush()
        os._exit(code)
    sys.exit(code)
