from __future__ import annotations

from .colour_design_system import C, color
from .display_helpers import _err, _info
from .engine import OZoneEngine
from .helpers import clean_domain
from .session_state import _engine

# ═══════════════════════════════════════════════════════════════
# MENU INPUT HELPERS
# ═══════════════════════════════════════════════════════════════


def _ask_domain() -> str:
    try:
        raw = input(color("  [»] Target domain: ", C.CYAN)).strip()
    except EOFError:
        return ""
    domain = clean_domain(raw)
    if raw and not domain:
        _err("Enter a domain name such as example.com")
    return domain

def _ask_dns_servers() -> None:
    try:
        raw = input(color(
            f"  [»] DNS servers (comma-sep, Enter = {', '.join(OZoneEngine.DNS_SERVERS)}): ",
            C.CYAN,
        )).strip()
    except EOFError:
        raw = ""
    if raw:
        servers = [s.strip() for s in raw.split(",") if s.strip()]
        try:
            _engine.set_dns_servers(servers)
            _info(f"Using DNS: {', '.join(servers)}")
        except ValueError as exc:
            _err(f"{exc} — using the default servers")
            _engine.set_dns_servers(list(OZoneEngine.DNS_SERVERS))
    else:
        _engine.set_dns_servers(list(OZoneEngine.DNS_SERVERS))

def _ask_threads(default: int = 30) -> int:
    try:
        raw = input(color(
            f"  [»] Threads (default {default}): ", C.CYAN)).strip()
        t = int(raw or str(default))
        return max(1, min(t, 200))
    except (ValueError, EOFError):
        return default

def _ask_save() -> bool:
    try:
        ans = input(color("\n  [»] Save report? (y/n): ",
                          C.YELLOW)).strip().lower()
        return ans in ("y", "yes")
    except EOFError:
        return False
