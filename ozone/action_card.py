from __future__ import annotations

from .compare import compare_results, load_report, print_changes, save_changes
from .domain_check import _domain_answers
from typing import Optional
import time
from datetime import datetime

from .banner import banner
from .display_helpers import _err, _info, _section, _warn
from .email_sec import stamp_grade
from .helpers import clean_domain, pause
from .menu_input import _ask_dns_servers, _ask_domain, _ask_save
from .models import ScanResult
from .optional_deps import HAVE_DNS
from .report_savers import _save_report, as_dict
from .results_printer import print_open_points, print_posture, record_text
from .session_state import _engine
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# ACTION 9 — DNS Posture Card
# ═══════════════════════════════════════════════════════════════


def collect_card(domain: str) -> Optional[ScanResult]:
    """The scan behind the card; None, with the reason on screen, without a basis."""
    t0 = time.time()
    records = _engine.resolve_all(domain)
    if not _domain_answers(domain, records):
        return None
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
        axfr=dict(_engine.axfr),
        zone=domain if ns_recs else _engine.zone_of(domain),
        checked=["records", "wildcard", "DNSSEC"] + (["name servers", "AXFR"] if ns_recs else []),
        undetermined=list(_engine.undetermined),
    )
    stamp_grade(res)
    return res


def _finish(res: ScanResult, save: bool, baseline: str) -> int:
    """Save and compare; the exit code of the command line."""
    if save and not _save_report(res, state._output_dir):
        return 1
    if not baseline:
        return 0
    try:
        rows = compare_results(load_report(baseline), as_dict(res))
    except ValueError as exc:
        _err(str(exc))
        return 1
    print_changes(rows)
    if state._save_changes and not save_changes(res.target, rows, state._output_dir):
        return 1
    return 3 if rows else 0


def _checked_name(raw: str) -> str:
    if not HAVE_DNS:
        _err("dnspython not installed")
        return ""
    domain = clean_domain(raw)
    if not domain:
        _err("Enter a domain name such as example.com")
    return domain


def run_card(raw: str, save: bool, baseline: str = "") -> int:
    domain = _checked_name(raw)
    if not domain:
        return 2
    _engine.begin()
    res = collect_card(domain)
    if res is None:
        return 1
    state._last_res = res
    print_posture(res)
    return _finish(res, save, baseline)


def run_records(raw: str, save: bool, baseline: str = "") -> int:
    domain = _checked_name(raw)
    if not domain:
        return 2
    _engine.begin()
    t0 = time.time()
    records = _engine.resolve_all(domain)
    if not _domain_answers(domain, records):
        return 1
    spf, dmarc = _engine.analyse_email_security(records)
    if not records:
        _warn("No records found.")
    else:
        for rtype, recs in records.items():
            for rec in recs:
                print(f"  {rtype:<10} {record_text(rec)}")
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
        checked=["records"],
        undetermined=list(_engine.undetermined),
    )
    print_open_points(state._last_res)
    return _finish(state._last_res, save, baseline)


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
    res = collect_card(domain)
    if res is None:
        pause()
        return
    state._last_res = res
    print_posture(state._last_res)
    if _ask_save():
        _save_report(state._last_res, state._output_dir)
    pause()
