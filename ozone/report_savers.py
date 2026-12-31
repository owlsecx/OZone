from __future__ import annotations

from dataclasses import asdict
import html
import json
import os
import re
from datetime import datetime
from pathlib import Path

from .display_helpers import _err, _ok
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .results_printer import posture_rows, record_text, shown
from .helpers import _write_private, default_report_dir, tool_home
from .identity_constants import VERSION
from .models import ScanResult
from . import session_state as state

CREDIT = "khaled.s.haddad  ·  owlsec.org"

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
        "Wildcard  : " + shown(res, "wildcard", res.wildcard)
        + (f"  IPs: {', '.join(res.wildcard_ips)}" if res.wildcard else ""),
        "DNSSEC    : " + shown(res, "DNSSEC", res.dnssec),
        "OpenRes   : " + shown(res, "name servers", res.open_resolver),
        "Recursion : " + shown(res, "name servers", res.recursion),
        "=" * 66, "",
    ]
    if res.posture_grade:
        lines += [
            "── POSTURE CARD " + "─" * 49,
            f"  Grade : {res.posture_grade}  {res.posture_score}/100",
        ] + [f"  {text}" for _, text in posture_rows(res)]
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
                lines.append(f"  {rtype:<10} {record_text(r)}")
        lines.append("")

    if res.undetermined:
        lines += ["No answer for: " + ", ".join(res.undetermined), ""]
    if res.axfr:
        lines.append("── ZONE TRANSFER PER NAME SERVER " + "─" * 32)
        lines += [f"  {host:<40} {answer}" for host, answer in res.axfr.items()]
        lines.append("")
    if res.zone_transfer:
        lines += [f"── ZONE TRANSFER ({len(res.zone_transfer)} names) " + "─" * 30]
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

def as_dict(res: ScanResult) -> dict:
    """The result as saved: null stands for 'not checked' and 'not determined'."""
    out = asdict(res)
    for name, key in (("wildcard", "wildcard"), ("dnssec", "DNSSEC"),
                      ("open_resolver", "name servers"), ("recursion", "name servers")):
        if shown(res, key, out[name]) not in ("YES", "NO"):
            out[name] = None
    return out


def _save_json(res: ScanResult, path: str) -> None:
    _write_private(
        Path(path),
        json.dumps(
            {"tool": "OZone", "version": VERSION,
             "developer": "khaled.s.haddad",
             "website": "owlsec.org",
             "results": as_dict(res)},
            indent=2, ensure_ascii=False,
        ) + "\n",
    )


def _html_report(res: ScanResult) -> str:
    severity = {"ok": "good", "warn": "medium", "alert": "critical", "info": "info"}
    body = html_tiles([
        ("Grade", res.posture_grade or "–", f"{res.posture_score}/100" if res.posture_grade else "not graded"),
        ("Records", sum(len(v) for v in res.records.values()) if "records" in res.checked else "–", ""),
        ("Subdomains", len(res.subdomains) if "subdomains" in res.checked else "–", ""),
        ("Takeover candidates", len(res.takeover_candidates) if "subdomains" in res.checked else "–", "")])
    if res.undetermined:
        body += f"<p>No answer for: {html.escape(', '.join(res.undetermined))}</p>"
    if res.posture_grade:
        body += "<h2>Posture card</h2>" + html_table(["Check", "Result"], [
            [(html.escape(text.split(": ", 1)[0]), "n"),
             (html_chip(level, severity[level]) + " " + html.escape(text.split(": ", 1)[1]), "b")]
            for level, text in posture_rows(res)])
        body += "".join(f"<p>{html.escape(note)}</p>" for note in res.posture_notes)
    else:
        body += "<h2>Checks</h2>" + html_table(["Check", "Result"], [
            [name, shown(res, key, value)] for name, key, value in (
                ("Wildcard DNS", "wildcard", res.wildcard), ("DNSSEC", "DNSSEC", res.dnssec),
                ("Open resolver", "name servers", res.open_resolver),
                ("Recursion", "name servers", res.recursion))])
    issues = [("SPF", i) for i in (res.spf.issues if res.spf else [])]
    issues += [("DMARC", i) for i in (res.dmarc.issues if res.dmarc else [])]
    if issues:
        body += "<h2>Mail findings</h2>" + html_table(["Record", "Finding"], issues)
    if res.records or res.subdomains or res.reverse_dns or res.zone_transfer:
        body += html_search("Filter…")
    if res.records:
        body += "<h2>DNS records</h2>" + html_table(["Type", "Value", "TTL"], [
            [(html.escape(kind), "n"), (html.escape(record_text(rec)), "b"), "" if rec.ttl is None else rec.ttl]
            for kind, recs in res.records.items() for rec in recs], find=True)
    if res.axfr:
        body += "<h2>Zone transfer</h2>" + html_table(["Name server", "Answer"], [
            [(html.escape(host), "n"), (html_chip(answer, "critical" if answer == "open" else
                                                  "medium" if answer == "no answer" else "good"), "n")]
            for host, answer in res.axfr.items()])
    if res.zone_transfer:
        body += html_table(["Name in the zone"], [[(html.escape(n), "b")] for n in res.zone_transfer], find=True)
    if res.subdomains:
        body += "<h2>Subdomains</h2>" + html_table(["Name", "IPv4", "IPv6", "Alias of", "Takeover"], [
            [(html.escape(s.full_domain), "b"), s.ip, s.ipv6, (html.escape(s.cname or ""), "b"),
             (html_chip(s.takeover_svc, "critical") if s.takeover_vuln else "", "n")]
            for s in res.subdomains], find=True)
    if res.reverse_dns:
        body += "<h2>Reverse DNS</h2>" + html_table(["Address", "Names"], [
            [ip, (html.escape(", ".join(names)), "b")] for ip, names in res.reverse_dns.items()], find=True)
    if res.errors:
        body += "<h2>Errors</h2>" + "".join(f"<p>{html.escape(x)}</p>" for x in res.errors)
    return html_page("OZone", VERSION, CREDIT, res.target,
                     [("Scanned", res.timestamp[:19].replace("T", " ")), ("DNS servers", ", ".join(res.dns_servers))], body)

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

def _free_base(outdir: str, name: str) -> str:
    """Path without extension; a report of the same second is not overwritten."""
    folder = _prepare_dir(outdir or state._output_dir or default_report_dir())
    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = re.sub(r"[^a-zA-Z0-9._-]", "_", name)[:80] or "scan"
    base = path = os.path.join(folder, f"ozone_{safe}_{ts}")
    count = 1
    while os.path.exists(path + ".json"):
        count += 1
        path = f"{base}_{count}"
    return path


def _save_report(res: ScanResult, outdir: str = "") -> bool:
    try:
        base = _free_base(outdir, res.target)
        _save_txt(res, base + ".txt")
        _save_json(res, base + ".json")
        _write_private(Path(base + ".html"), _html_report(res))
    except OSError as exc:
        _err(f"Report not saved: {exc.strerror or exc} ({exc.filename or outdir})")
        return False
    _ok(f"TXT   → {base}.txt")
    _ok(f"JSON  → {base}.json")
    _ok(f"HTML  → {base}.html")
    return True
