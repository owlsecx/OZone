from __future__ import annotations

from typing import Optional

from .engine import OZoneEngine
from .helpers import default_report_dir
from .models import ScanResult

# ═══════════════════════════════════════════════════════════════════
#   SESSION STATE
# ═══════════════════════════════════════════════════════════════════
# Runtime state shared across the interactive actions. `_output_dir`
# and `_last_res` are reassigned at runtime, so other modules access
# them qualified (session_state._output_dir, ...) to see the live
# value; `_engine` is a single long-lived resolver instance.

_output_dir: str = default_report_dir()
_save_changes: bool = False      # -o was given: write the comparison too
_engine:   OZoneEngine           = OZoneEngine()
_last_res: Optional[ScanResult]  = None
