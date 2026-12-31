from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

# ═══════════════════════════════════════════════════════════════
# DATA STRUCTURES
# ═══════════════════════════════════════════════════════════════


@dataclass
class DNSRecord:
    type:     str
    value:    str
    ttl:      Optional[int] = None
    priority: Optional[int] = None
    source:   str           = ""      # name the record belongs to, if a parent of the target

@dataclass
class SubdomainInfo:
    subdomain:     str
    full_domain:   str
    ip:            str
    ipv6:          str              = ""
    cname:         Optional[str]    = None
    takeover_vuln: bool             = False
    takeover_svc:  str              = ""
    records:       List             = field(default_factory=list)
    open_ports:    List[int]        = field(default_factory=list)

@dataclass
class SPFResult:
    raw:        str
    valid:      bool
    mechanisms: List[str] = field(default_factory=list)
    issues:     List[str] = field(default_factory=list)

@dataclass
class DMARCResult:
    raw:    str
    policy: str
    rua:    str
    source: str       = ""
    issues: List[str] = field(default_factory=list)

@dataclass
class ScanResult:
    target:              str
    timestamp:           str
    dns_servers:         List[str]
    wildcard:            bool
    wildcard_ips:        List[str]
    recursion:           bool
    open_resolver:       bool
    dnssec:              bool
    records:             Dict[str, List[DNSRecord]]
    subdomains:          List[SubdomainInfo]
    zone_transfer:       Optional[List[str]]
    reverse_dns:         Dict[str, List[str]]
    takeover_candidates: List[SubdomainInfo]
    spf:                 Optional[SPFResult]    = None
    dmarc:               Optional[DMARCResult]  = None
    errors:              List[str]              = field(default_factory=list)
    scan_duration_s:     float                  = 0.0
    posture_score:       Optional[int]          = None
    posture_grade:       str                    = ""
    posture_notes:       List[str]              = field(default_factory=list)
    asn_text:            str                    = ""
    asn_address:         str                    = ""
    axfr_count:          int                    = 0
    axfr:                Dict[str, str]         = field(default_factory=dict)
    zone:                str                    = ""
    checked:             List[str]              = field(default_factory=list)
    undetermined:        List[str]              = field(default_factory=list)
