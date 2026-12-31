from __future__ import annotations

from .results_printer import print_open_points
import os
import threading
import time
from datetime import datetime

from .banner import banner
from .colour_design_system import C, color
from .display_helpers import _alert, _err, _info, _ok, _progress_bar, _section, _warn
from .helpers import pause
from .menu_input import _ask_dns_servers, _ask_domain, _ask_save, _ask_threads
from .models import ScanResult
from .optional_deps import HAVE_DNS
from .report_savers import _save_report
from .session_state import _engine
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# ACTION 4 — Subdomain Brute-Force
# ═══════════════════════════════════════════════════════════════


def action_bruteforce() -> None:
    banner()
    _section("SUBDOMAIN BRUTE-FORCE + TAKEOVER DETECTION")
    print()
    if not HAVE_DNS:
        _err("dnspython not installed")
        pause(); return

    domain = _ask_domain()
    if not domain: pause(); return
    _ask_dns_servers()

    try:
        wordlist = input(color("  [»] Wordlist path: ", C.CYAN)).strip()
    except EOFError:
        wordlist = ""
    if not wordlist or not os.path.isfile(wordlist):
        _err(f"File not found: {wordlist}")
        pause(); return

    threads = _ask_threads()
    _engine.threads = threads

    # Wildcard pre-check
    _info("Pre-checking wildcard …")
    wc, wc_ips = _engine.detect_wildcard(domain)
    if wc:
        _warn(f"Wildcard detected — false positives will be filtered  {color(str(wc_ips), C.DIM)}")

    with open(wordlist, "r", errors="ignore") as fh:
        total = sum(1 for ln in fh if ln.strip())

    _info(f"Wordlist: {color(wordlist, C.WHITE)}  ({total:,} words)  threads={threads}")
    print()

    t0       = time.time()
    bar_lock = threading.Lock()

    def _prog(done: int, tot: int) -> None:
        _progress_bar(done, tot, bar_lock)

    found, takeover = _engine.brute_subdomains(
        domain, wordlist, _prog, wc_ips)
    print()
    dur = time.time() - t0
    print()

    if not found:
        _info("No subdomains found.")
    else:
        _ok(f"{len(found)} subdomain(s) found  │  "
            f"{color(str(len(takeover)), C.RED if takeover else C.DIM)} takeover candidates  │  "
            f"{dur:.1f}s")
        print()
        for s in found:
            if s.takeover_vuln:
                _alert(f"{color(s.full_domain, C.RED + C.BOLD)}"
                       f"  →  {color(s.cname or '', C.ORANGE)}"
                       f"  {color('[' + s.takeover_svc + ']', C.MAGENTA)}")
            else:
                ip_s  = color(f"  {s.ip}", C.DIM) if s.ip else ""
                ip6_s = color(f"  [{s.ipv6}]", C.DIM) if s.ipv6 else ""
                cn_s  = color(f"  → {s.cname}", C.DIM) if s.cname else ""
                print(f"  {color('[+]', C.GREEN)}  "
                      f"{color(s.full_domain, C.WHITE)}"
                      f"{ip_s}{ip6_s}{cn_s}")

    state._last_res = ScanResult(
        target=domain, timestamp=datetime.now().isoformat(),
        dns_servers=_engine.dns_servers,
        wildcard=wc, wildcard_ips=wc_ips,
        recursion=False, open_resolver=False, dnssec=False,
        records={}, subdomains=found, zone_transfer=None,
        reverse_dns={}, takeover_candidates=takeover,
        errors=[], scan_duration_s=round(dur, 2),
        checked=["wildcard", "subdomains"],
        undetermined=list(_engine.undetermined),
    )
    print_open_points(state._last_res)
    if _ask_save(): _save_report(state._last_res, state._output_dir)
    pause()
