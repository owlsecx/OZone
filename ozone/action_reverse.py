from __future__ import annotations

import itertools
import ipaddress
import time
from datetime import datetime
from typing import List

from .banner import banner
from .colour_design_system import C, color
from .display_helpers import _err, _info, _section, _warn
from .engine import OZoneEngine
from .helpers import pause
from .menu_input import _ask_save, _ask_threads
from .models import ScanResult
from .optional_deps import HAVE_DNS
from .report_savers import _save_report
from .session_state import _engine
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# ACTION 5 — Reverse DNS
# ═══════════════════════════════════════════════════════════════


def action_reverse() -> None:
    banner()
    _section("REVERSE DNS LOOKUP")
    print()
    if not HAVE_DNS:
        _err("dnspython not installed")
        pause(); return

    try:
        raw = input(color(
            "  [»] IPs or CIDR (e.g. 1.2.3.4, 10.0.0.0/24): ",
            C.CYAN)).strip()
    except EOFError:
        raw = ""
    if not raw: pause(); return

    ips: List[str] = []
    errors: List[str] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "/" in part:
                net  = ipaddress.ip_network(part, strict=False)
                hosts = list(itertools.islice(net.hosts(), 2049))
                if len(hosts) > 2048:
                    _warn(f"{part}: truncating to first 2048 hosts")
                    hosts = hosts[:2048]
                ips += [str(h) for h in hosts]
            else:
                ipaddress.ip_address(part)
                ips.append(part)
        except ValueError:
            _warn(f"Invalid IP/CIDR: {part}")
            errors.append(f"Invalid: {part}")

    if not ips:
        _err("No valid IPs parsed.")
        pause(); return

    _engine.set_dns_servers(list(OZoneEngine.DNS_SERVERS))
    threads = _ask_threads(50)
    _engine.threads = threads
    _info(f"Performing reverse DNS on {len(ips):,} IPs  threads={threads} …")
    print()

    t0      = time.time()
    results = _engine.reverse_batch(ips)
    dur     = time.time() - t0

    resolved = 0
    for ip in ips:
        if ip in results:
            resolved += 1
            print(f"  {color(ip + ':', C.CYAN):<30} "
                  f"{color(', '.join(results[ip]), C.WHITE)}")
        else:
            print(f"  {color(ip + ':', C.DIM):<30} "
                  f"{color('(no answer)' if ip in _engine.reverse_lost else '(no PTR)', C.DIM)}")

    print()
    _info(f"Resolved: {resolved}/{len(ips)}  │  {dur:.1f}s")

    state._last_res = ScanResult(
        target=raw[:50], timestamp=datetime.now().isoformat(),
        dns_servers=_engine.dns_servers,
        wildcard=False, wildcard_ips=[],
        recursion=False, open_resolver=False, dnssec=False,
        records={}, subdomains=[], zone_transfer=None,
        reverse_dns=results, takeover_candidates=[],
        errors=errors, scan_duration_s=round(dur, 2),
        checked=["reverse"],
        undetermined=list(_engine.undetermined),
    )
    if _ask_save(): _save_report(state._last_res, state._output_dir)
    pause()
