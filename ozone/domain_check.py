from __future__ import annotations

from typing import Dict, List

from .display_helpers import _err
from .models import DNSRecord
from .session_state import _engine

# ═══════════════════════════════════════════════════════════════
# IS THERE ANYTHING TO JUDGE?
# ═══════════════════════════════════════════════════════════════


def _domain_answers(domain: str, records: Dict[str, List[DNSRecord]]) -> bool:
    """False, with the reason on screen, if no result can be given."""
    if _engine.no_answer():
        _err("No answer from the DNS servers: " + ", ".join(_engine.dns_servers))
        return False
    if not _engine.exists(domain, records):
        _err(f"{domain} does not exist")
        return False
    return True
