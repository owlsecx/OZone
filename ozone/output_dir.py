from __future__ import annotations

import sys

from .colour_design_system import C, color
from .display_helpers import _err, _info
from .helpers import default_report_dir
from .report_savers import _prepare_dir
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# OUTPUT DIRECTORY SELECTOR
# ═══════════════════════════════════════════════════════════════


def _ask_output_dir() -> None:
    print()
    print(color("  ┌─ OUTPUT DIRECTORY ──────────────────────────────────", C.YELLOW + C.BOLD))
    private = default_report_dir()
    choices = [
        ("1", private,                "Private reports (default)"),
        ("2", "./ozone_reports",      "./ozone_reports"),
        ("3", "/tmp/ozone",           "/tmp/ozone (ephemeral)"),
        ("4", None,                   "Enter custom path"),
    ]
    for num, p, desc in choices:
        print(f"    {color(num, C.CYAN)}  {color(p or desc, C.WHITE)}"
              + (color(f"  — {desc}", C.DIM) if p and p != desc else ""))
    print()
    try:
        sys.stdout.write(color("  Choice [1-4, default=1]: ", C.CYAN))
        sys.stdout.flush()
        ch = input().strip() or "1"
    except EOFError:
        ch = "1"

    mapping = {"1": private, "2": "./ozone_reports", "3": "/tmp/ozone"}
    if ch in mapping:
        state._output_dir = mapping[ch]
    elif ch == "4":
        try:
            sys.stdout.write(color("  Enter path: ", C.CYAN))
            sys.stdout.flush()
            state._output_dir = input().strip() or private
        except EOFError:
            state._output_dir = private
    else:
        state._output_dir = private

    try:
        state._output_dir = _prepare_dir(state._output_dir)
    except OSError as exc:
        _err(f"Cannot use {state._output_dir}: {exc.strerror or exc}")
        state._output_dir = private
    _info(f"Reports will be saved to: {color(state._output_dir, C.WHITE)}")
