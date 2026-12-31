from __future__ import annotations

from .banner import banner
from .colour_design_system import C, color
from .compare import compare_results, load_report, print_changes, save_changes
from .display_helpers import _err, _section
from .helpers import pause
from .menu_input import _ask_save
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# ACTION C — Compare Two Reports
# ═══════════════════════════════════════════════════════════════


def action_compare() -> None:
    banner()
    _section("COMPARE TWO SCANS OF ONE DOMAIN")
    print()
    old = input(color("  [»] Earlier JSON report: ", C.CYAN)).strip()
    new = input(color("  [»] Later JSON report: ", C.CYAN)).strip() if old else ""
    if not new:
        pause()
        return
    try:
        later = load_report(new)
        rows = compare_results(load_report(old), later)
    except ValueError as exc:
        _err(str(exc))
        pause()
        return
    print_changes(rows)
    if _ask_save():
        save_changes(later["target"], rows, state._output_dir)
    pause()
