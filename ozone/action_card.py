from __future__ import annotations

import time
from datetime import datetime

from .banner import banner
from .display_helpers import _err, _info, _section, _warn
from .email_sec import stamp_grade
from .helpers import clean_domain, pause
from .menu_input import _ask_dns_servers, _ask_domain, _ask_save
from .models import ScanResult
from .optional_deps import HAVE_DNS
from .report_savers import _save_report
from .results_printer import print_posture
from .session_state import _engine
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# ACTION 9 — DNS Posture Card
# ═══════════════════════════════════════════════════════════════


def collect_card(domain: str) -> ScanResult:
    t0 = time.time()
    records = _engine.resolve_all(domain)
    spf, dmarc = _engine.analyse_email_security(records)
    wildcard, wildcard_ips = _engine.detect_wildcard(domain)
    dnssec = _engine.check_dnssec(domain)
    recursive, open_ips, _ns_ips = _engine.audit_nameservers(domain)
    ns_recs = records.get("NS", [])
    transferred = _engine.zone_transfer(domain, ns_recs) if ns_recs else None
    axfr_count = len(transferred) if transferred else 0
    asn_text, asn_address = _engine.lookup_asn_for_records(records)
    res = ScanResult(
        target=domain,
        timestamp=datetime.now().isoformat(),
        dns_servers=list(_engine.dns_servers),
        wildcard=wildcard,
        wildcard_ips=wildcard_ips,
        recursion=bool(recursive),
        open_resolver=bool(open_ips),
        dnssec=dnssec,
        records=records,
        subdomains=[],
        zone_transfer=None,
        reverse_dns={},
        takeover_candidates=[],
        spf=spf,
        dmarc=dmarc,
        errors=[],
        scan_duration_s=round(time.time() - t0, 2),
        asn_text=asn_text,
        asn_address=asn_address,
        axfr_count=axfr_count,
    )
    stamp_grade(res)
    return res


def run_card(raw: str, save: bool) -> int:
    if not HAVE_DNS:
        _err("dnspython not installed")
        return 2
    domain = clean_domain(raw)
    if not domain:
        _err("Enter a domain name such as example.com")
        return 2
    state._last_res = collect_card(domain)
    print_posture(state._last_res)
    if save:
        _save_report(state._last_res, state._output_dir)
    return 0


def run_records(raw: str, save: bool) -> int:
    if not HAVE_DNS:
        _err("dnspython not installed")
        return 2
    domain = clean_domain(raw)
    if not domain:
        _err("Enter a domain name such as example.com")
        return 2
    t0 = time.time()
    records = _engine.resolve_all(domain)
    spf, dmarc = _engine.analyse_email_security(records)
    if not records:
        _warn("No records found.")
    else:
        for rtype, recs in records.items():
            for rec in recs:
                print(f"  {rtype:<10} {rec.value}")
    if spf:
        _info("SPF: " + spf.raw[:70])
    if dmarc:
        _info(f"DMARC: p={dmarc.policy}")
    state._last_res = ScanResult(
        target=domain,
        timestamp=datetime.now().isoformat(),
        dns_servers=list(_engine.dns_servers),
        wildcard=False,
        wildcard_ips=[],
        recursion=False,
        open_resolver=False,
        dnssec=False,
        records=records,
        subdomains=[],
        zone_transfer=None,
        reverse_dns={},
        takeover_candidates=[],
        spf=spf,
        dmarc=dmarc,
        errors=[],
        scan_duration_s=round(time.time() - t0, 2),
    )
    if save:
        _save_report(state._last_res, state._output_dir)
    return 0


def action_card() -> None:
    banner()
    _section("DNS POSTURE CARD")
    print()
    if not HAVE_DNS:
        _err("dnspython not installed")
        pause()
        return
    domain = _ask_domain()
    if not domain:
        pause()
        return
    _ask_dns_servers()
    print()
    state._last_res = collect_card(domain)
    print_posture(state._last_res)
    if _ask_save():
        _save_report(state._last_res, state._output_dir)
    pause()
