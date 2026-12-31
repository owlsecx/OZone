from __future__ import annotations

from typing import List, Optional, Sequence, Tuple
from typing import TYPE_CHECKING as _TYPE_CHECKING

from .models import DMARCResult, DNSRecord, SPFResult

if _TYPE_CHECKING:
    from .models import ScanResult

# ═══════════════════════════════════════════════════════════════
# SPF / DMARC ANALYSER
# ═══════════════════════════════════════════════════════════════


def spf_all(raw: str) -> str:
    """The closing 'all' with its qualifier; a bare 'all' means '+all'."""
    for token in raw.lower().split():
        if token.lstrip("+-~?") == "all":
            return token if token[0] in "+-~?" else "+all"
    return ""


class EmailSecAnalyser:

    @staticmethod
    def parse_spf(txt_records: List[DNSRecord]) -> Optional[SPFResult]:
        found = [r.value for r in txt_records
                 if r.value.lower().split(" ")[0] == "v=spf1"]
        if not found:
            return None
        raw = found[0]
        issues: List[str] = []
        mechs   = raw.split()
        closing = spf_all(raw)
        if len(found) > 1:
            issues.append(f"{len(found)} SPF records — receivers treat this as an error")
        if closing == "+all":
            issues.append("'+all' authorizes every sender")
        if closing == "?all":
            issues.append("'?all' neutral — provides no protection")
        includes = [m for m in mechs if m.lower().startswith("include:")]
        if len(includes) > 10:
            issues.append("More than 10 'include' lookups — may exceed DNS limit")
        if not closing and not any(m.lower().startswith("redirect=") for m in mechs):
            issues.append("No 'all' mechanism — SPF incomplete")
        return SPFResult(
            raw=raw,
            valid=len(issues) == 0,
            mechanisms=mechs[1:],
            issues=issues,
        )

    @staticmethod
    def parse_dmarc(txt_records: List[DNSRecord]) -> Optional[DMARCResult]:
        found = [r for r in txt_records
                 if r.value.lower().startswith("v=dmarc1")]
        if not found:
            return None
        raw, source = found[0].value, found[0].source
        issues: List[str] = []
        if len(found) > 1:
            issues.append(f"{len(found)} DMARC records — receivers ignore all of them")
        tags = {}
        for part in raw.split(";"):
            key, _, value = part.partition("=")
            tags.setdefault(key.strip().lower(), value.strip())
        policy = tags.get("p", "none").lower()
        if source:              # a parent's record: 'sp' is meant for the names below it
            policy = tags.get("sp", policy).lower()
        rua = tags.get("rua", "")
        if policy == "none":
            issues.append("p=none — no enforcement, only monitoring")
        if not rua:
            issues.append("No 'rua' tag — aggregate reports disabled")
        return DMARCResult(raw=raw, policy=policy, rua=rua, source=source, issues=issues)


GRADED = {"TXT": "SPF", "DMARC": "DMARC", "DNSSEC": "DNSSEC", "CAA": "CAA",
          "wildcard": "wildcard", "AXFR": "zone transfer", "NS": "NS records",
          "name servers": "open resolver"}


def grade_posture(
    spf: Optional[SPFResult],
    dmarc: Optional[DMARCResult],
    dnssec: bool,
    axfr_open: bool,
    ns_open: bool,
    caa: bool,
    wildcard: bool,
    unknown: Sequence[str] = (),
) -> Tuple[int, str, List[str]]:
    score = 100
    notes: List[str] = []
    if spf is None and "TXT" in unknown:
        pass
    elif spf is None:
        score -= 15
        notes.append("No SPF (-15)")
    else:
        closing = spf_all(spf.raw)
        if closing == "+all":
            score -= 25
            notes.append("SPF +all (-25)")
        elif closing == "?all":
            score -= 10
            notes.append("SPF ?all (-10)")
    if dmarc is None and "DMARC" in unknown:
        pass
    elif dmarc is None:
        score -= 15
        notes.append("No DMARC (-15)")
    elif (dmarc.policy or "").lower() == "none":
        score -= 8
        notes.append("DMARC p=none (-8)")
    if not dnssec and "DNSSEC" not in unknown:
        score -= 10
        notes.append("No DNSSEC (-10)")
    if axfr_open:
        score -= 30
        notes.append("Zone transfer open (-30)")
    if ns_open:
        score -= 25
        notes.append("Authoritative NS is recursive or an open resolver (-25)")
    if not caa and "CAA" not in unknown:
        score -= 5
        notes.append("No CAA (-5)")
    if wildcard:
        score -= 5
        notes.append("Wildcard DNS (-5)")
    lost = [name for key, name in GRADED.items() if key in unknown]
    if lost:
        notes.append("Not determined, no points taken: " + ", ".join(lost))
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
        res.undetermined,
    )
    res.posture_score = score
    res.posture_grade = letter
    res.posture_notes = notes
