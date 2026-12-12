from __future__ import annotations

from .colour_design_system import C, clear, color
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
    print(color("  ╔═══════════════════════════════════════════════════════╗", C.CYAN))
    print(color("  ║  ", C.CYAN) +
          color("DNS Enumeration & Zone Inspector  ", C.BOLD + C.WHITE) +
          color(VERSION, C.MAGENTA + C.BOLD) +
          color("  │  owlsec.org  ", C.DIM + C.CYAN) +
          color("║", C.CYAN))
    print(color("  ║  ", C.CYAN) +
          color("Developer: ", C.DIM) + color("khaled.s.haddad", C.CYAN) +
          color("   Platform: ", C.DIM) + color("Debian GNU/Linux", C.GREEN) +
          color("           ║", C.CYAN))
    dns_st = (color(f"dnspython {DNS_VERSION}  ✔", C.GREEN)
              if HAVE_DNS
              else color("dnspython MISSING — pip install dnspython", C.RED + C.BOLD))
    req_st = color("requests ✔", C.GREEN) if HAVE_REQUESTS else color("requests optional", C.DIM)
    print(color("  ║  ", C.CYAN) +
          dns_st + color("   ", C.RESET) + req_st +
          color("                               ║", C.CYAN))
    print(color("  ╚═══════════════════════════════════════════════════════╝", C.CYAN))
    print()
