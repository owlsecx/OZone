from __future__ import annotations

from .results_printer import print_axfr
from .domain_check import _domain_answers
import time
from datetime import datetime

from .banner import banner
from .colour_design_system import C, color
from .display_helpers import _alert, _err, _info, _ok, _section, _warn
from .helpers import pause
from .menu_input import _ask_dns_servers, _ask_domain, _ask_save
from .models import ScanResult
from .optional_deps import HAVE_DNS
from .report_savers import _save_report
from .session_state import _engine
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# ACTION 3 — Zone Transfer
# ═══════════════════════════════════════════════════════════════


def action_zone_transfer() -> None:
    banner()
    _section("ZONE TRANSFER ATTEMPT")
    print()
    if not HAVE_DNS:
        _err("dnspython not installed")
        pause(); return

    domain = _ask_domain()
    if not domain: pause(); return
    _ask_dns_servers()
    print()
    t0 = time.time()

    _info("Resolving NS records …")
    records = _engine.resolve_all(domain)
    if not _domain_answers(domain, records):
        pause()
        return
    ns_recs = records.get("NS", [])
    if not ns_recs:
        _warn("No answer for the NS records" if "NS" in _engine.undetermined else
              f"No name servers of its own: part of the zone {_engine.zone_of(domain) or 'above it'}")
        pause(); return

    _info(f"NS servers: {color(', '.join(r.value for r in ns_recs), C.CYAN)}")
    print()
    _info("Attempting AXFR zone transfer on each NS …")
    zt = _engine.zone_transfer(domain, ns_recs)

    if zt:
        _alert(f"Zone transfer SUCCESSFUL — {color(str(len(zt)), C.RED + C.BOLD)} names LEAKED")
        print()
        for rec in zt[:45]:
            print(f"  {color('[ZT]', C.RED + C.BOLD)}  {color(rec, C.WHITE)}")
        if len(zt) > 45:
            print(color(f"  … and {len(zt) - 45} more", C.DIM))
    elif "AXFR" in _engine.undetermined:
        _warn("No name server answered")
    else:
        _ok("No zone transfer")

    dur = time.time() - t0
    state._last_res = ScanResult(
        target=domain, timestamp=datetime.now().isoformat(),
        dns_servers=_engine.dns_servers,
        wildcard=False, wildcard_ips=[],
        recursion=False, open_resolver=False, dnssec=False,
        records=records, subdomains=[], zone_transfer=zt,
        reverse_dns={}, takeover_candidates=[],
        errors=[], scan_duration_s=round(dur, 2),
        checked=["records", "AXFR"],
        undetermined=list(_engine.undetermined),
        axfr=dict(_engine.axfr), zone=domain,
    )
    print()
    print_axfr(state._last_res)
    if _ask_save(): _save_report(state._last_res, state._output_dir)
    pause()
