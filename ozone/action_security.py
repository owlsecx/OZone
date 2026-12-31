from __future__ import annotations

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
# ACTION 2 — Security Checks
# ═══════════════════════════════════════════════════════════════


def action_security() -> None:
    banner()
    _section("SECURITY & CONFIGURATION CHECKS")
    print()
    if not HAVE_DNS:
        _err("dnspython not installed")
        pause(); return

    domain = _ask_domain()
    if not domain: pause(); return
    _ask_dns_servers()
    print()
    t0 = time.time()

    _info("Checking wildcard DNS …")
    wc, wc_ips = _engine.detect_wildcard(domain)
    if wc:
        _warn(f"Wildcard DETECTED  IPs: {color(', '.join(wc_ips), C.ORANGE)}")
    elif "wildcard" in _engine.undetermined:
        _warn("Wildcard: not determined, no DNS answer")
    else:
        _ok("No wildcard DNS detected")

    _info("Checking DNSSEC …")
    dnssec = _engine.check_dnssec(domain)
    (_ok if dnssec else _warn)(
        "DNSSEC: " + ("enabled" if dnssec else "not determined"
                     if "DNSSEC" in _engine.undetermined else "NOT enabled"))

    _info("Auditing the domain's authoritative name servers …")
    recursive, open_ips, ns_ips = _engine.audit_nameservers(domain)
    recursion = bool(recursive)
    open_res = bool(open_ips)
    if not ns_ips:
        _warn("The name servers gave no address"
              if "name servers" in _engine.undetermined else
              f"No name servers of its own: part of the zone {_engine.zone_of(domain) or 'above it'}")
    else:
        _info("Authoritative NS: " + ", ".join(ns_ips))
        for ns in ns_ips:
            if ns in open_ips:
                _alert(f"{color(ns, C.WHITE)} is an OPEN RESOLVER")
            elif ns in recursive:
                _warn(f"{ns}  allows recursion")
            elif ns in _engine.silent_ns:
                _warn(f"{ns} did not answer")
    judged = ns_ips and "name servers" not in _engine.undetermined
    if judged and not recursion:
        _ok("Authoritative NS does not allow recursion")
    if judged and not open_res:
        _ok("Authoritative NS is not an open resolver")

    dur = time.time() - t0
    state._last_res = ScanResult(
        target=domain, timestamp=datetime.now().isoformat(),
        dns_servers=_engine.dns_servers,
        wildcard=wc, wildcard_ips=wc_ips,
        recursion=recursion, open_resolver=open_res, dnssec=dnssec,
        records={}, subdomains=[], zone_transfer=None,
        reverse_dns={}, takeover_candidates=[],
        errors=[], scan_duration_s=round(dur, 2),
        checked=["wildcard", "DNSSEC"] + (["name servers"] if ns_ips else []),
        undetermined=list(_engine.undetermined),
    )
    if _ask_save(): _save_report(state._last_res, state._output_dir)
    pause()
