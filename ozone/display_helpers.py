from __future__ import annotations

import threading

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# DISPLAY HELPERS
# ═══════════════════════════════════════════════════════════════


def _ok(msg: str)    -> None: print(f"  {color('[✔]', C.GREEN)}  {color(msg, C.WHITE)}")
def _warn(msg: str)  -> None: print(f"  {color('[!]', C.ORANGE)}  {color(msg, C.YELLOW)}")
def _alert(msg: str) -> None: print(f"  {color('[ALERT]', C.BG_RED + C.BOLD)}  {msg}")
def _info(msg: str)  -> None: print(f"  {color('[*]', C.CYAN)}  {color(msg, C.DIM + C.WHITE)}")
def _err(msg: str)   -> None: print(f"  {color('[✘]', C.RED)}  {color(msg, C.RED)}")

def _section(title: str) -> None:
    print()
    width = 66 - len(title) - 6
    print(color(f"  ┌─ {title} " + "─" * max(width, 2), C.YELLOW + C.BOLD))

def _flag(val: bool,
          true_col:  str = C.GREEN,
          false_col: str = C.RED) -> str:
    return color("YES" if val else "NO", true_col if val else false_col)

def _progress_bar(done: int, total: int,
                  lock: threading.Lock,
                  prefix: str = "") -> None:
    if total == 0:
        return
    pct    = done / total * 100
    filled = int(46 * done / total)
    bar    = "█" * filled + "░" * (46 - filled)
    eta    = ""
    with lock:
        print(
            color(f"\r  {prefix}[{bar}] {done:,}/{total:,}"
                  f"  {pct:.1f}%  ", C.CYAN),
            end="", flush=True)
