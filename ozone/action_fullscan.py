from __future__ import annotations

from .domain_check import _domain_answers
import os
import threading
import time
from datetime import datetime
from typing import Dict, List

from .banner import banner
from .colour_design_system import C, color
from .display_helpers import _alert, _err, _info, _ok, _progress_bar, _section, _warn
from .email_sec import stamp_grade
from .helpers import SEP, pause
from .menu_input import _ask_dns_servers, _ask_domain, _ask_save, _ask_threads
from .models import ScanResult
from .optional_deps import HAVE_DNS
from .report_savers import _save_report
from .results_printer import _print_results, print_posture
from .session_state import _engine
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# ACTION 6 — Full Scan
# ═══════════════════════════════════════════════════════════════


def _checked_by_full_scan(ns_recs: list, wordlist: str, ips: list) -> List[str]:
    out = ["records", "wildcard", "DNSSEC"]
    if ns_recs:
        out += ["name servers", "AXFR"]
    if wordlist and os.path.isfile(wordlist):
        out.append("subdomains")
    if ips:
        out.append("reverse")
    return out


def action_full_scan() -> None:
    banner()
    _section("FULL DNS SCAN — ALL MODULES")
    print()
    if not HAVE_DNS:
        _err("dnspython not installed")
        pause(); return

    domain = _ask_domain()
    if not domain: pause(); return
    _ask_dns_servers()

    try:
        wordlist = input(color(
            "  [»] Wordlist for subdomains (Enter to skip): ",
            C.CYAN)).strip()
    except EOFError:
        wordlist = ""

    threads = _ask_threads()
    _engine.threads = threads

    errors: List[str] = []
    t0 = time.time()
    print()
    _info("Starting full scan …")
    print()

    # 1 — Records
    _info("Resolving DNS records …")
    records = _engine.resolve_all(domain)
    if not _domain_answers(domain, records):
        pause()
        return
    _ok(f"{sum(len(v) for v in records.values())} records found")

    # 2 — SPF / DMARC
    spf, dmarc = _engine.analyse_email_security(records)
    if spf:
        icon = color("[✔]", C.GREEN) if spf.valid else color("[!]", C.ORANGE)
        _info(f"SPF: {icon}  {spf.raw[:60]}")
        for i in spf.issues: _warn(f"SPF: {i}")
    if dmarc:
        pclr = C.GREEN if dmarc.policy in ("reject", "quarantine") else C.ORANGE
        _info(f"DMARC policy: {color(dmarc.policy, pclr)}"
              + (f"  rua: {dmarc.rua}" if dmarc.rua else ""))

    # 3 — Wildcard
    _info("Checking wildcard …")
    wc, wc_ips = _engine.detect_wildcard(domain)
    if "wildcard" in _engine.undetermined:
        _warn("Wildcard: not determined, no DNS answer")
    else:
        (_warn if wc else _ok)(
            f"Wildcard: {'DETECTED  ' + ', '.join(wc_ips) if wc else 'none'}")

    # 4 — DNSSEC
    _info("Checking DNSSEC …")
    dnssec = _engine.check_dnssec(domain)
    (_ok if dnssec else _warn)(
        "DNSSEC: " + ("enabled" if dnssec else "not determined"
                     if "DNSSEC" in _engine.undetermined else "NOT enabled"))

    # 5 — Authoritative NS recursion / open resolver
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
                _warn(f"{ns} allows recursion")
            elif ns in _engine.silent_ns:
                _warn(f"{ns} did not answer")
    if ns_ips and not recursion and not open_res and "name servers" not in _engine.undetermined:
        _ok("Authoritative name servers are not open resolvers")

    # 6 — Zone Transfer
    ns_recs = records.get("NS", [])
    zt = None
    if ns_recs:
        _info("Attempting zone transfer …")
        zt = _engine.zone_transfer(domain, ns_recs)
        if zt:
            _alert(f"Zone transfer SUCCESSFUL — {len(zt)} names")
        elif "AXFR" in _engine.undetermined:
            _warn("Zone transfer: no answer from the name servers")
        else:
            _ok("Zone transfer denied")

    # 7 — Subdomain brute-force
    found, takeover = [], []
    if wordlist and os.path.isfile(wordlist):
        bar_lock = threading.Lock()
        _info("Brute-forcing subdomains …")
        found, takeover = _engine.brute_subdomains(
            domain, wordlist,
            lambda d, t: _progress_bar(d, t, bar_lock),
            wc_ips,
        )
        print()
        _ok(f"{len(found)} subdomains  │  {len(takeover)} takeover candidates")
    elif wordlist:
        _warn(f"Wordlist not found: {wordlist}")
        errors.append(f"Wordlist not found: {wordlist}")

    # 8 — Reverse DNS on found IPs
    all_ips = list({s.ip for s in found if s.ip})
    rev: Dict[str, List[str]] = {}
    if all_ips:
        _info(f"Reverse DNS on {len(all_ips)} IPs …")
        rev = _engine.reverse_batch(all_ips)
        _ok(f"{len(rev)} PTR records resolved")

    asn_text, asn_address = _engine.lookup_asn_for_records(records)
    dur = time.time() - t0
    state._last_res = ScanResult(
        target=domain, timestamp=datetime.now().isoformat(),
        dns_servers=_engine.dns_servers,
        wildcard=wc, wildcard_ips=wc_ips,
        recursion=recursion, open_resolver=open_res, dnssec=dnssec,
        records=records, subdomains=found, zone_transfer=zt,
        reverse_dns=rev, takeover_candidates=takeover,
        spf=spf, dmarc=dmarc, errors=errors,
        scan_duration_s=round(dur, 2),
        checked=_checked_by_full_scan(ns_recs, wordlist, all_ips),
        undetermined=list(_engine.undetermined),
        axfr=dict(_engine.axfr), zone=domain if ns_recs else _engine.zone_of(domain),
        asn_text=asn_text, asn_address=asn_address,
    )
    stamp_grade(state._last_res)

    print()
    print(SEP)
    _print_results(state._last_res)
    print_posture(state._last_res)

    if _ask_save(): _save_report(state._last_res, state._output_dir)
    pause()
