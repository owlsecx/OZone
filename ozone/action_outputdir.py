from __future__ import annotations

from .banner import banner
from .display_helpers import _section
from .helpers import pause
from .output_dir import _ask_output_dir

# ═══════════════════════════════════════════════════════════════
# ACTION 8 — Output Directory
# ═══════════════════════════════════════════════════════════════


def action_output_dir() -> None:
    banner()
    _section("OUTPUT DIRECTORY SETUP")
    _ask_output_dir()
    pause()
