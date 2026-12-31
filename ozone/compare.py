from __future__ import annotations

import html
import ipaddress
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from .colour_design_system import C, color
from .display_helpers import _err, _ok, _section
from .helpers import _write_private
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .identity_constants import VERSION
from .report_savers import CREDIT, _free_base

# ═══════════════════════════════════════════════════════════════
# COMPARISON OF TWO SCANS OF ONE DOMAIN
# ═══════════════════════════════════════════════════════════════


def load_report(path: str) -> Dict[str, Any]:
    """Results of a JSON report; raises ValueError with the reason."""
    try:
        doc = json.loads(Path(os.path.expanduser(path)).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except ValueError as exc:
        raise ValueError(f"{path}: not valid JSON") from exc
    res = doc.get("results") if isinstance(doc, dict) and doc.get("tool") == "OZone" else None
    if not isinstance(res, dict) or not isinstance(res.get("records"), dict) or not res.get("target"):
        raise ValueError(f"{path}: not a JSON report of OZone")
    if "checked" not in res:        # OZone 1 did not say what it had checked
        res["checked"] = ["records"] if res["records"] else []
    return res


def _facts(res: Dict[str, Any]) -> Dict[str, Dict[str, List[str]]]:
    """Values to compare; what was not checked or not answered is left out."""
    checked, lost = res["checked"], res.get("undetermined") or []
    facts: Dict[str, Dict[str, List[str]]] = {}
    if "records" in checked:
        facts["record"] = {}
        for kind in ("A", "AAAA", "NS", "MX", "TXT", "SOA", "CNAME", "PTR", "SRV", "CAA", "_DMARC"):
            if kind.strip("_") in lost:
                continue
            values = []
            for rec in res["records"].get(kind, []):
                value = rec["value"]
                if kind == "MX":
                    value = f"[{rec['priority']}] {value}"
                if kind == "SOA":           # the serial number changes with every edit
                    value = " ".join(value.split()[:2] + value.split()[3:])
                values.append(value)
            facts["record"][kind.strip("_")] = values
    facts["check"] = {name: ["yes" if res[key] else "no"] for name, key in (
        ("wildcard", "wildcard"), ("DNSSEC", "dnssec"), ("open resolver", "open_resolver"),
        ("recursion", "recursion")) if len(checked) > 1 and res.get(key) is not None}
    if "AXFR" in checked and "AXFR" not in lost:
        facts["check"]["zone transfer"] = ["open" if res.get("axfr_count") or res.get("zone_transfer") else "closed"]
    if res.get("posture_grade") and not lost:
        facts["grade"] = {"grade": [f"{res['posture_grade']} {res['posture_score']}/100"]}
    if "subdomains" in checked and not lost:
        facts["subdomain"] = {s["full_domain"]: ["found" + (f", alias of {s['cname']}" if s["cname"] else "")
                                                 + (f", takeover candidate ({s['takeover_svc']})" if s["takeover_vuln"] else "")]
                              for s in res["subdomains"]}
    if "reverse" in checked and not lost:
        facts["reverse"] = res["reverse_dns"]
    return facts


def _same_networks(old: List[str], new: List[str]) -> bool:
    """Large hosters answer with other addresses of the same networks each time."""
    def networks(ips: List[str]) -> set:
        return {ipaddress.ip_network(f"{ip}/{32 if ':' in ip else 16}", strict=False) for ip in ips}
    return bool(networks(old) & networks(new))


OPTIONAL = ("subdomain", "reverse")      # here a name that is missing is a result


def compare_results(old: Dict[str, Any], new: Dict[str, Any]) -> List[Dict[str, str]]:
    if old["target"] != new["target"]:
        raise ValueError(f"the reports are about different targets: {old['target']}, {new['target']}")
    a, b, rows = _facts(old), _facts(new), []
    for what in ("grade", "check", "record", "subdomain", "reverse"):
        x, y = a.get(what), b.get(what)
        if x is None or y is None:
            continue
        for name in list(y) + [n for n in x if n not in y]:
            if what not in OPTIONAL and (name not in x or name not in y):
                continue
            before, after = x.get(name, []), y.get(name, [])
            if name in ("A", "AAAA") and _same_networks(before, after):
                continue
            gone, came = sorted(set(before) - set(after)), sorted(set(after) - set(before))
            if gone or came:
                rows.append({"what": what, "name": name, "old": ", ".join(gone), "new": ", ".join(came)})
    return rows


def print_changes(rows: List[Dict[str, str]]) -> None:
    _section("CHANGES SINCE THE EARLIER SCAN")
    for row in rows:
        print(f"  {color(row['what'].ljust(10), C.CYAN)}{color(row['name'], C.BOLD + C.WHITE)}")
        if row["old"]:
            print(f"      {color('- ' + row['old'], C.RED)}")
        if row["new"]:
            print(f"      {color('+ ' + row['new'], C.GREEN)}")
    if not rows:
        _ok("No differences")


def save_changes(target: str, rows: List[Dict[str, str]], outdir: str = "") -> bool:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    text = "\n".join([f"OZone {VERSION} — comparison of two scans", f"Target : {target}", f"Time   : {now}", ""]
                     + [f"{r['what']:<10} {r['name']}\n    - {r['old'] or '(nothing)'}\n    + {r['new'] or '(nothing)'}"
                        for r in rows] + ([] if rows else ["No differences"])) + "\n"
    body = html_tiles([("Changes", len(rows), "")])
    body += html_search("Filter…") + html_table(["What", "Name", "Only before", "Only now"], [
        [(html_chip(r["what"]), "n"), (html.escape(r["name"]), "b"), (html.escape(r["old"] or "–"), "b"),
         (html.escape(r["new"] or "–"), "b")] for r in rows], find=True) if rows else "<h2>No differences</h2>"
    try:
        base = _free_base(outdir, target + "_changes")
        _write_private(Path(base + ".txt"), text)
        _write_private(Path(base + ".json"), json.dumps(
            {"tool": "OZone", "version": VERSION, "target": target, "generated": now, "changes": rows},
            indent=2, ensure_ascii=False) + "\n")
        _write_private(Path(base + ".html"), html_page(
            "OZone", VERSION, CREDIT, f"{target}: comparison of two scans", [("Generated", now)], body))
    except OSError as exc:
        _err(f"Comparison not saved: {exc.strerror or exc} ({exc.filename or outdir})")
        return False
    _ok(f"Comparison → {base}.txt / .json / .html")
    return True
