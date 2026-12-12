from __future__ import annotations

import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from .display_helpers import _ok
from .helpers import _write_private, default_report_dir, tool_home
from .identity_constants import VERSION
from .models import ScanResult
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# REPORT SAVERS
# ═══════════════════════════════════════════════════════════════


def _save_txt(res: ScanResult, path: str) -> None:
    lines = [
        f"OZone {VERSION}  ·  khaled.s.haddad  ·  owlsec.org",
        "=" * 66,
        f"Target    : {res.target}",
        f"Timestamp : {res.timestamp[:19]}",
        f"Duration  : {res.scan_duration_s:.1f}s",
        f"DNS       : {', '.join(res.dns_servers)}",
        f"Wildcard  : {'YES  IPs: ' + ', '.join(res.wildcard_ips) if res.wildcard else 'NO'}",
        f"DNSSEC    : {'YES' if res.dnssec else 'NO'}",
        f"OpenRes   : {'YES' if res.open_resolver else 'NO'}",
        f"Recursion : {'YES' if res.recursion else 'NO'}",
        "=" * 66, "",
    ]
    if res.posture_grade:
        axfr = ("open (" + str(res.axfr_count)
                + " names, list omitted)") if res.axfr_count else "closed"
        asn = res.asn_text or "unavailable"
        if res.asn_address:
            asn += f"  ({res.asn_address})"
        lines += [
            "── POSTURE CARD " + "─" * 49,
            f"  Grade : {res.posture_grade}  {res.posture_score}/100",
            f"  AXFR  : {axfr}",
            f"  ASN   : {asn}",
        ]
        for note in res.posture_notes:
            lines.append(f"  [!] {note}")
        lines.append("")
    if res.spf:
        lines += [f"── SPF " + "─" * 58,
                  f"  {res.spf.raw}"]
        for i in res.spf.issues:
            lines.append(f"  [!] {i}")
        lines.append("")

    if res.dmarc:
        lines += [f"── DMARC " + "─" * 56,
                  f"  policy={res.dmarc.policy}  rua={res.dmarc.rua}",
                  f"  {res.dmarc.raw}"]
        for i in res.dmarc.issues:
            lines.append(f"  [!] {i}")
        lines.append("")

    if res.records:
        lines.append("── DNS RECORDS " + "─" * 50)
        for rtype, recs in res.records.items():
            for r in recs:
                if rtype == "MX":
                    lines.append(f"  {rtype:<10} [{r.priority}] {r.value}")
                else:
                    lines.append(f"  {rtype:<10} {r.value}")
        lines.append("")

    if res.zone_transfer:
        lines += [f"── ZONE TRANSFER ({len(res.zone_transfer)} records) " + "─" * 30]
        lines += [f"  {r}" for r in res.zone_transfer]
        lines.append("")

    if res.takeover_candidates:
        lines += [f"── TAKEOVER CANDIDATES ({len(res.takeover_candidates)}) " + "─" * 25]
        for s in res.takeover_candidates:
            lines.append(f"  [VULN/{s.takeover_svc}] {s.full_domain}  →  {s.cname}")
        lines.append("")

    if res.subdomains:
        lines += [f"── SUBDOMAINS ({len(res.subdomains)}) " + "─" * 45]
        for s in res.subdomains:
            tag  = f"[VULN/{s.takeover_svc}]" if s.takeover_vuln else "[OK]    "
            ip_s = f"  {s.ip}" if s.ip else ""
            ip6s = f"  [{s.ipv6}]" if s.ipv6 else ""
            cn_s = f"  → {s.cname}" if s.cname else ""
            lines.append(f"  {tag} {s.full_domain}{ip_s}{ip6s}{cn_s}")
        lines.append("")

    if res.reverse_dns:
        lines += [f"── REVERSE DNS ({len(res.reverse_dns)}) " + "─" * 45]
        for ip, names in res.reverse_dns.items():
            lines.append(f"  {ip:<20} {', '.join(names)}")
        lines.append("")

    lines += ["─" * 66, f"OZone {VERSION}  ·  khaled.s.haddad  ·  owlsec.org"]
    _write_private(Path(path), "\n".join(lines))

def _save_json(res: ScanResult, path: str) -> None:
    def _clean(obj: Any) -> Any:
        if isinstance(obj, list):
            return [_clean(i) for i in obj]
        if isinstance(obj, dict):
            return {k: _clean(v) for k, v in obj.items()}
        if hasattr(obj, "__dataclass_fields__"):
            return {k: _clean(getattr(obj, k))
                    for k in obj.__dataclass_fields__}
        return obj

    _write_private(
        Path(path),
        json.dumps(
            {"tool": "OZone", "version": VERSION,
             "developer": "khaled.s.haddad",
             "website": "owlsec.org",
             "results": _clean(res)},
            indent=2, ensure_ascii=False,
        ),
    )

def _prepare_dir(path: str) -> str:
    folder = Path(os.path.expanduser(path or default_report_dir()))
    folder.mkdir(parents=True, exist_ok=True)
    home = tool_home()
    try:
        if folder == home or home in folder.parents:
            current = folder
            while True:
                os.chmod(current, 0o700)
                if current == home:
                    break
                current = current.parent
    except OSError:
        pass
    return str(folder)

def _save_report(res: ScanResult, outdir: str = "") -> None:
    folder = _prepare_dir(outdir or state._output_dir or default_report_dir())
    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = re.sub(r"[^a-zA-Z0-9._-]", "_", res.target)[:80] or "scan"
    base = os.path.join(folder, f"ozone_{safe}_{ts}")
    txt  = base + ".txt"
    jsn  = base + ".json"
    _save_txt(res, txt)
    _save_json(res, jsn)
    _ok(f"TXT   → {txt}")
    _ok(f"JSON  → {jsn}")
