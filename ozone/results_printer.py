from __future__ import annotations

from typing import List, Tuple
from .colour_design_system import C, color
from .display_helpers import _alert, _err, _flag, _info, _ok, _section, _warn
from .helpers import SEP2
from .models import DNSRecord, ScanResult

# ═══════════════════════════════════════════════════════════════
# RESULTS PRINTER
# ═══════════════════════════════════════════════════════════════


def _grade_color(letter: str) -> str:
    return {
        "A": C.GREEN,
        "B": C.CYAN,
        "C": C.YELLOW,
        "D": C.ORANGE,
        "F": C.RED,
    }.get(letter, C.WHITE)


def _posture_label(res: ScanResult) -> str:
    if not res.posture_grade or res.posture_score is None:
        return color("n/a", C.DIM)
    return (color(res.posture_grade, _grade_color(res.posture_grade) + C.BOLD)
            + color(f"  {res.posture_score}/100", C.WHITE))


def shown(res: ScanResult, key: str, value: bool) -> str:
    """YES or NO only for what was really checked."""
    if key not in res.checked:
        return "not checked"
    if key in res.undetermined and not value:
        return "not determined"
    return "YES" if value else "NO"


def record_text(rec: DNSRecord) -> str:
    value = f"[{rec.priority}] {rec.value}" if rec.type == "MX" else rec.value
    return value + (f"  (from {rec.source})" if rec.source else "")


def not_a_zone(res: ScanResult) -> bool:
    return not res.records.get("NS") and "NS" not in res.undetermined


def posture_rows(res: ScanResult) -> List[Tuple[str, str]]:
    """(level, text) of the posture card."""
    lost, rows = res.undetermined, []

    def missing(name: str, key: str, text: str) -> None:
        rows.append(("warn", f"{name}: " + (
            "not determined, no DNS answer" if key in lost else text)))

    if res.spf:
        rows.append(("info", "SPF: " + res.spf.raw))
    else:
        missing("SPF", "TXT", "not published")
    if res.dmarc:
        rows.append(("info", f"DMARC: p={res.dmarc.policy}"
                     + (f"  (from {res.dmarc.source})" if res.dmarc.source else "")))
    else:
        missing("DMARC", "DMARC", "not published")
    if res.dnssec:
        rows.append(("ok", "DNSSEC: signed"))
    else:
        missing("DNSSEC", "DNSSEC", "not signed")
    caa = res.records.get("CAA")
    if caa:
        rows.append(("ok", "CAA: present"
                     + (f"  (from {caa[0].source})" if caa[0].source else "")))
    else:
        missing("CAA", "CAA", "not published")
    if res.wildcard:
        rows.append(("warn", "Wildcard: yes"))
    elif "wildcard" in lost:
        missing("Wildcard", "wildcard", "")
    else:
        rows.append(("ok", "Wildcard: no"))
    if not_a_zone(res):
        rows.append(("info", "AXFR, name servers: not checked, the name is part of the zone "
                     + (res.zone or "above it")))
    else:
        if res.axfr_count:
            rows.append(("alert", f"AXFR: open ({res.axfr_count} names, list omitted)"))
        elif "AXFR" in lost or "NS" in lost:
            rows.append(("warn", "AXFR: not determined, no answer from the name servers"))
        else:
            rows.append(("ok", "AXFR: closed"))
        if res.open_resolver:
            rows.append(("alert", "Authoritative NS: open resolver"))
        elif res.recursion:
            rows.append(("warn", "Authoritative NS: recursion enabled"))
        elif "name servers" in lost or "NS" in lost:
            rows.append(("warn", "Authoritative NS: not determined, no answer"))
        else:
            rows.append(("ok", "Authoritative NS: not an open resolver"))
    rows.append(("info", f"ASN {res.asn_address or 'address'}: {res.asn_text}"
                 if res.asn_text else "ASN: unavailable"))
    return rows


def print_posture(res: ScanResult) -> None:
    letter = res.posture_grade or "?"
    score = 0 if res.posture_score is None else res.posture_score
    _section("DNS POSTURE CARD")
    print(f"  {color(res.target, C.BOLD + C.WHITE)}  "
          f"{color(letter, _grade_color(letter) + C.BOLD)}  "
          f"{color(str(score) + '/100', C.WHITE)}")
    show = {"ok": _ok, "warn": _warn, "alert": _alert, "info": _info}
    for level, text in posture_rows(res):
        show[level](text)
    for note in res.posture_notes:
        _warn(note)


def print_axfr(res: ScanResult) -> None:
    for host, answer in res.axfr.items():
        (_alert if answer == "open" else _warn if answer == "no answer" else _ok)(
            f"{host}: {'zone transfer ' + answer if answer != 'no answer' else answer}")


def print_open_points(res: ScanResult) -> None:
    if res.undetermined:
        _warn("No answer for: " + ", ".join(res.undetermined))


def _print_results(res: ScanResult) -> None:
    print()
    print(SEP2)
    print(color(f"  SCAN RESULTS — {res.target.upper()}", C.BOLD + C.WHITE))
    print(SEP2)

    # Target overview
    _section("TARGET OVERVIEW")
    rows = [
        ("Domain",        color(res.target,                          C.WHITE)),
        ("Timestamp",     color(res.timestamp[:19],                  C.DIM)),
        ("Duration",      color(f"{res.scan_duration_s:.1f}s",       C.DIM)),
        ("DNS Servers",   color(", ".join(res.dns_servers),          C.CYAN)),
        ("Wildcard DNS", _flag(shown(res, "wildcard", res.wildcard), C.RED, C.GREEN)),
        ("DNSSEC", _flag(shown(res, "DNSSEC", res.dnssec), C.GREEN, C.RED)),
        ("Open Resolver", _flag(shown(res, "name servers", res.open_resolver), C.RED, C.GREEN)),
        ("Recursion", _flag(shown(res, "name servers", res.recursion), C.YELLOW, C.GREEN)),
    ]
    if res.posture_grade:
        rows.append(("Posture", _posture_label(res)))
    for k, v in rows:
        print(f"  {color(f'{k}:', C.DIM):<30} {v}")

    if res.wildcard and res.wildcard_ips:
        print(f"  {color('Wildcard IPs:', C.DIM):<30} "
              f"{color(', '.join(res.wildcard_ips), C.ORANGE)}")

    # DNS Records
    if res.records:
        _section("DNS RECORDS")
        for rtype, recs in res.records.items():
            if not recs:
                continue
            for r in recs:
                rt_c = color(f"  {rtype:<10}", C.CYAN + C.BOLD)
                ttl = f"  {color(f'TTL={r.ttl}', C.DIM)}" if r.ttl else ""
                val = color(record_text(r), C.WHITE) + ttl
                print(f"{rt_c} {val}")

    # SPF
    if res.spf:
        _section("SPF ANALYSIS")
        icon = color("[✔]", C.GREEN) if res.spf.valid else color("[!]", C.ORANGE)
        print(f"  {icon}  {color(res.spf.raw[:80], C.DIM)}")
        for issue in res.spf.issues:
            _warn(issue)
        if not res.spf.issues:
            _ok("SPF configuration looks valid")

    # DMARC
    if res.dmarc:
        _section("DMARC ANALYSIS")
        pclr = (C.GREEN if res.dmarc.policy in ("reject", "quarantine")
                else C.ORANGE)
        print(f"  {color('Policy:', C.DIM)} {color(res.dmarc.policy, pclr + C.BOLD)}"
              f"  {color('RUA:', C.DIM)} {color(res.dmarc.rua or '(none)', C.WHITE)}")
        for issue in res.dmarc.issues:
            _warn(issue)
        if not res.dmarc.issues:
            _ok("DMARC configuration looks good")

    # Zone Transfer
    if res.zone_transfer:
        _section(f"ZONE TRANSFER  ({len(res.zone_transfer)} names LEAKED)")
        for rec in res.zone_transfer[:35]:
            print(f"  {color('[ZT]', C.RED + C.BOLD)}  {color(rec, C.WHITE)}")
        if len(res.zone_transfer) > 35:
            print(color(f"  … and {len(res.zone_transfer) - 35} more names", C.DIM))

    # Takeover candidates
    if res.takeover_candidates:
        _section(f"SUBDOMAIN TAKEOVER CANDIDATES ({len(res.takeover_candidates)})")
        for s in res.takeover_candidates:
            svc = color(f"[{s.takeover_svc}]", C.MAGENTA) if s.takeover_svc else ""
            _alert(f"{color(s.full_domain, C.RED + C.BOLD)}"
                   f"  →  {color(s.cname or '', C.ORANGE)}"
                   f"  {svc}")

    # Subdomains
    if res.subdomains:
        normal = [s for s in res.subdomains if not s.takeover_vuln]
        _section(f"SUBDOMAINS FOUND ({len(res.subdomains)})")
        for s in normal[:60]:
            ip_s  = color(f"  {s.ip}", C.DIM) if s.ip else ""
            ip6_s = color(f"  [{s.ipv6}]", C.DIM) if s.ipv6 else ""
            cn_s  = color(f"  → {s.cname}", C.DIM) if s.cname else ""
            print(f"  {color('[+]', C.GREEN)}  "
                  f"{color(s.full_domain, C.WHITE)}"
                  f"{ip_s}{ip6_s}{cn_s}")
        if len(normal) > 60:
            print(color(f"  … and {len(normal) - 60} more", C.DIM))

    # Reverse DNS
    if res.reverse_dns:
        _section(f"REVERSE DNS ({len(res.reverse_dns)} resolved)")
        for ip, names in list(res.reverse_dns.items())[:25]:
            print(f"  {color(ip + ':', C.CYAN):<28} {color(', '.join(names), C.WHITE)}")
        if len(res.reverse_dns) > 25:
            print(color(f"  … and {len(res.reverse_dns) - 25} more", C.DIM))

    print_open_points(res)

    # Errors
    if res.errors:
        _section("ERRORS / WARNINGS")
        for e in res.errors:
            _err(e)

    print()
    print(SEP2)
    _info(
        f"Subdomains: {color(str(len(res.subdomains)), C.WHITE)}"
        f"  │  Takeover: {color(str(len(res.takeover_candidates)), C.RED if res.takeover_candidates else C.DIM)}"
        f"  │  Records: {color(str(sum(len(v) for v in res.records.values())), C.WHITE)}"
        f"  │  Duration: {color(f'{res.scan_duration_s:.1f}s', C.DIM)}"
    )
    print(SEP2)
