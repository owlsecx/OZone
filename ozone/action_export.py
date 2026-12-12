from __future__ import annotations

from .banner import banner
from .colour_design_system import C, color
from .display_helpers import _info, _section, _warn
from .helpers import pause
from .report_savers import _save_report
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# ACTION 7 — Export Last
# ═══════════════════════════════════════════════════════════════


def action_export_last() -> None:
    banner()
    _section("EXPORT LAST SCAN")
    print()
    if not state._last_res:
        _warn("No scan results in memory. Run a scan first.")
        pause(); return
    _info(f"Last scan: {color(state._last_res.target, C.WHITE)}"
          f"  {color(state._last_res.timestamp[:19], C.DIM)}"
          f"  {color(f'{state._last_res.scan_duration_s:.1f}s', C.DIM)}")
    print()
    _save_report(state._last_res, state._output_dir)
    pause()
