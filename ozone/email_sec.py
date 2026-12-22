from __future__ import annotations

from typing import List, Optional, Tuple
from typing import TYPE_CHECKING as _TYPE_CHECKING

from .models import DMARCResult, DNSRecord, SPFResult

if _TYPE_CHECKING:
    from .models import ScanResult

# ═══════════════════════════════════════════════════════════════
# SPF / DMARC ANALYSER
# ═══════════════════════════════════════════════════════════════


class EmailSecAnalyser:

    @staticmethod
    def parse_spf(txt_records: List[DNSRecord]) -> Optional[SPFResult]:
        raw = next(
            (r.value for r in txt_records
             if r.value.lower().startswith("v=spf1")),
            None,
        )
        if not raw:
            return None
        issues: List[str] = []
        mechs   = raw.split()
        if "+all" in mechs:
            issues.append("'+all' authorizes every sender")
        if "?all" in mechs:
            issues.append("'?all' neutral — provides no protection")
        includes = [m for m in mechs if m.lower().startswith("include:")]
        if len(includes) > 10:
            issues.append("More than 10 'include' lookups — may exceed DNS limit")
        if not any(m in raw for m in ("~all", "-all", "?all", "+all")):
            issues.append("No 'all' mechanism — SPF incomplete")
        return SPFResult(
            raw=raw,
            valid=len(issues) == 0,
            mechanisms=mechs[1:],
            issues=issues,
        )

    @staticmethod
    def parse_dmarc(txt_records: List[DNSRecord]) -> Optional[DMARCResult]:
        raw = next(
            (r.value for r in txt_records
             if r.value.lower().startswith("v=dmarc1")),
            None,
        )
        if not raw:
            return None
        issues: List[str] = []
        policy = "none"
        rua    = ""
        for part in raw.split(";"):
            part = part.strip()
            if part.lower().startswith("p="):
                policy = part[2:].strip().lower()
            elif part.lower().startswith("rua="):
                rua = part[4:].strip()
        if policy == "none":
            issues.append("p=none — no enforcement, only monitoring")
        if not rua:
            issues.append("No 'rua' tag — aggregate reports disabled")
        return DMARCResult(raw=raw, policy=policy, rua=rua, issues=issues)


def grade_posture(
    spf: Optional[SPFResult],
    dmarc: Optional[DMARCResult],
    dnssec: bool,
    axfr_open: bool,
    ns_open: bool,
    caa: bool,
    wildcard: bool,
) -> Tuple[int, str, List[str]]:
    score = 100
    notes: List[str] = []
    if spf is None:
        score -= 15
        notes.append("No SPF (-15)")
    else:
        tokens = spf.raw.split()
        if "+all" in tokens:
            score -= 25
            notes.append("SPF +all (-25)")
        elif "?all" in tokens:
            score -= 10
            notes.append("SPF ?all (-10)")
    if dmarc is None:
        score -= 15
        notes.append("No DMARC (-15)")
    elif (dmarc.policy or "").lower() == "none":
        score -= 8
        notes.append("DMARC p=none (-8)")
    if not dnssec:
        score -= 10
        notes.append("No DNSSEC (-10)")
    if axfr_open:
        score -= 30
        notes.append("Zone transfer open (-30)")
    if ns_open:
        score -= 25
        notes.append("Authoritative NS is recursive or an open resolver (-25)")
    if not caa:
        score -= 5
        notes.append("No CAA (-5)")
    if wildcard:
        score -= 5
        notes.append("Wildcard DNS (-5)")
    score = max(0, min(100, score))
    if score >= 90:
        letter = "A"
    elif score >= 75:
        letter = "B"
    elif score >= 60:
        letter = "C"
    elif score >= 40:
        letter = "D"
    else:
        letter = "F"
    return score, letter, notes


def stamp_grade(res: "ScanResult") -> None:
    axfr_open = bool(res.zone_transfer) or res.axfr_count > 0
    if res.zone_transfer and not res.axfr_count:
        res.axfr_count = len(res.zone_transfer)
    score, letter, notes = grade_posture(
        res.spf,
        res.dmarc,
        res.dnssec,
        axfr_open,
        bool(res.open_resolver or res.recursion),
        bool(res.records.get("CAA")),
        res.wildcard,
    )
    res.posture_score = score
    res.posture_grade = letter
    res.posture_notes = notes
