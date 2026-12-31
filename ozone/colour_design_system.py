from __future__ import annotations

import os
import re
import sys
from typing import Any

# ═══════════════════════════════════════════════════════════════════
#   TERMINAL COLOR CONSTANTS
# ═══════════════════════════════════════════════════════════════════


class C:
    RED      = "\033[91m"
    GREEN    = "\033[92m"
    YELLOW   = "\033[93m"
    CYAN     = "\033[96m"
    WHITE    = "\033[97m"
    BOLD     = "\033[1m"
    RESET    = "\033[0m"
    MAGENTA  = "\033[95m"
    BLUE     = "\033[94m"
    DIM      = "\033[2m"
    ORANGE   = "\033[38;5;208m"
    UNDERLINE= "\033[4m"
    BG_RED   = "\033[41m"
    BG_DARK  = "\033[40m"


def color(text: Any, clr: str) -> str:
    return clr + str(text) + C.RESET


def strip_ansi(text: str) -> str:
    return re.sub(r"\033\[[0-9;]*[mK]", "", text)


def clear() -> None:
    if os.environ.get("OZONE_NO_CLEAR"):
        return
    if os.name == "nt":
        os.system("cls")
        return
    sys.stdout.write("\033[2J\033[H")
    sys.stdout.flush()
