from __future__ import annotations

from .results_printer import print_open_points, record_text
from .domain_check import _domain_answers
import time
from datetime import datetime

from .banner import banner
from .colour_design_system import C, color
from .display_helpers import _err, _info, _ok, _section, _warn
from .helpers import pause
from .menu_input import _ask_dns_servers, _ask_domain, _ask_save
from .models import ScanResult
from .optional_deps import HAVE_DNS
from .report_savers import _save_report
from .session_state import _engine
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# ACTION 1 — DNS Records
# ═══════════════════════════════════════════════════════════════


def action_records() -> None:
    banner()
    _section("DNS RECORDS LOOKUP")
    print()
    if not HAVE_DNS:
        _err("dnspython not installed — pip install dnspython")
        pause(); return

    domain = _ask_domain()
    if not domain: pause(); return
    _ask_dns_servers()
    _info(f"Resolving all record types for  {color(domain, C.WHITE)} …")
    print()

    t0      = time.time()
    records = _engine.resolve_all(domain)
    dur     = time.time() - t0
    if not _domain_answers(domain, records):
        pause()
        return

    if not records:
        _warn("No records found.")
    else:
        for rtype, recs in records.items():
            for r in recs:
                rt_c = color(f"  {rtype:<10}", C.CYAN + C.BOLD)
                val = color(record_text(r), C.WHITE)
                ttl = color(f"  TTL={r.ttl}", C.DIM) if r.ttl else ""
                print(f"{rt_c} {val}{ttl}")

    spf, dmarc = _engine.analyse_email_security(records)
    if spf:
        print()
        _section("SPF ANALYSIS")
        icon = color("[✔]", C.GREEN) if spf.valid else color("[!]", C.ORANGE)
        print(f"  {icon}  {color(spf.raw[:80], C.DIM)}")
        for i in spf.issues: _warn(i)
        if not spf.issues: _ok("SPF looks valid")

    if dmarc:
        _section("DMARC ANALYSIS")
        pclr = (C.GREEN if dmarc.policy in ("reject", "quarantine")
                else C.ORANGE)
        print(f"  {color('Policy:', C.DIM)} {color(dmarc.policy, pclr + C.BOLD)}"
              f"  {color('RUA:', C.DIM)} {color(dmarc.rua or '(none)', C.WHITE)}")
        for i in dmarc.issues: _warn(i)
        if not dmarc.issues: _ok("DMARC looks good")

    state._last_res = ScanResult(
        target=domain, timestamp=datetime.now().isoformat(),
        dns_servers=_engine.dns_servers,
        wildcard=False, wildcard_ips=[],
        recursion=False, open_resolver=False, dnssec=False,
        records=records, subdomains=[], zone_transfer=None,
        reverse_dns={}, takeover_candidates=[],
        spf=spf, dmarc=dmarc, errors=[],
        scan_duration_s=round(dur, 2),
        checked=["records"],
        undetermined=list(_engine.undetermined),
    )
    print_open_points(state._last_res)
    if _ask_save(): _save_report(state._last_res, state._output_dir)
    pause()
