from __future__ import annotations

from .colour_design_system import C, clear, color, strip_ansi
from .identity_constants import VERSION
from .optional_deps import DNS_VERSION, HAVE_DNS, HAVE_REQUESTS

# ═══════════════════════════════════════════════════════════════
# BANNER
# ═══════════════════════════════════════════════════════════════


def banner() -> None:
    clear()
    print(color(r"""
  ██████╗ ███████╗ ██████╗ ███╗   ██╗███████╗
 ██╔═══██╗╚══███╔╝██╔═══██╗████╗  ██║██╔════╝
 ██║   ██║  ███╔╝ ██║   ██║██╔██╗ ██║█████╗
 ██║   ██║ ███╔╝  ██║   ██║██║╚██╗██║██╔══╝
 ╚██████╔╝███████╗╚██████╔╝██║ ╚████║███████╗
  ╚═════╝ ╚══════╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝""", C.CYAN))
    print()
    dns_st = (color(f"dnspython {DNS_VERSION}  ✔", C.GREEN)
              if HAVE_DNS
              else color("dnspython MISSING — pip install dnspython", C.RED + C.BOLD))
    req_st = color("requests ✔", C.GREEN) if HAVE_REQUESTS else color("requests optional", C.DIM)
    lines = [
        color("DNS Enumeration & Zone Inspector  ", C.BOLD + C.WHITE)
        + color(VERSION, C.MAGENTA + C.BOLD) + color("  │  owlsec.org", C.DIM + C.CYAN),
        color("Developer: ", C.DIM) + color("khaled.s.haddad", C.CYAN)
        + color("   Platform: ", C.DIM) + color("Debian GNU/Linux", C.GREEN),
        dns_st + color("   ", C.RESET) + req_st,
    ]
    width = max(len(strip_ansi(line)) for line in lines) + 4
    print(color("  ╔" + "═" * width + "╗", C.CYAN))
    for line in lines:
        print(color("  ║  ", C.CYAN) + line + " " * (width - 2 - len(strip_ansi(line)))
              + color("║", C.CYAN))
    print(color("  ╚" + "═" * width + "╝", C.CYAN))
    print()
