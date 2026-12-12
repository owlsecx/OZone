from __future__ import annotations

from urllib import request as _urllib_req
import concurrent.futures
import ipaddress
import os
import random
import socket
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .email_sec import EmailSecAnalyser
from .helpers import _rdata_text
from .identity_constants import VERSION
from .models import DMARCResult, DNSRecord, SPFResult, SubdomainInfo
from .optional_deps import HAVE_DNS, HAVE_REQUESTS, _requests, dns
from .rate_limiter import RateLimiter
from .takeover_signatures import TAKEOVER_BODY_HINTS, TAKEOVER_SIGS

# ═══════════════════════════════════════════════════════════════
# CORE ENGINE
# ═══════════════════════════════════════════════════════════════


class OZoneEngine:

    DNS_SERVERS  = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
    RECORD_TYPES = [
        "A", "AAAA", "NS", "MX", "TXT", "SOA",
        "CNAME", "PTR", "SRV", "CAA",
    ]

    def __init__(self) -> None:
        self.dns_servers = list(self.DNS_SERVERS)
        self.timeout     = 5
        self.retries     = 3
        self.threads     = 30
        self.rate        = RateLimiter(150)
        self._resolver: Optional[Any] = None
        self._lock_setup = threading.Lock()
        self._setup_resolver()

    def _setup_resolver(self) -> None:
        if not HAVE_DNS:
            return
        with self._lock_setup:
            self._resolver                = dns.resolver.Resolver()
            self._resolver.nameservers    = self.dns_servers
            self._resolver.timeout        = self.timeout
            self._resolver.lifetime       = self.timeout * 2

    def set_dns_servers(self, servers: List[str]) -> None:
        self.dns_servers = servers
        self._setup_resolver()

    # ── Resolve with retry ──────────────────────────────────────

    def _resolve(self, domain: str, rtype: str) -> Optional[Any]:
        if not HAVE_DNS or not self._resolver:
            return None
        for attempt in range(self.retries):
            try:
                self.rate.acquire()
                return self._resolver.resolve(domain, rtype)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return None
            except dns.resolver.Timeout:
                if attempt < self.retries - 1:
                    time.sleep(0.3 * (attempt + 1))
            except dns.exception.DNSException:
                if attempt < self.retries - 1:
                    continue
            except Exception:
                if attempt < self.retries - 1:
                    continue
        return None

    # ── All record types ────────────────────────────────────────

    def resolve_all(self, domain: str) -> Dict[str, List[DNSRecord]]:
        records: Dict[str, List[DNSRecord]] = {}
        for rtype in self.RECORD_TYPES:
            try:
                answers = self._resolve(domain, rtype)
                if not answers:
                    continue
                lst: List[DNSRecord] = []
                for a in answers:
                    if rtype == "MX":
                        lst.append(DNSRecord(
                            type=rtype,
                            value=str(a.exchange),
                            priority=int(a.preference),
                            ttl=getattr(answers, "ttl", None),
                        ))
                    else:
                        lst.append(DNSRecord(
                            type=rtype,
                            value=_rdata_text(a),
                            ttl=getattr(answers, "ttl", None),
                        ))
                records[rtype] = lst
            except Exception:
                continue
        # Also query _dmarc TXT
        try:
            dmarc_ans = self._resolve(f"_dmarc.{domain}", "TXT")
            if dmarc_ans:
                records.setdefault("_DMARC", [])
                for a in dmarc_ans:
                    records["_DMARC"].append(
                        DNSRecord(type="_DMARC", value=_rdata_text(a)))
        except Exception:
            pass
        return records

    # ── Wildcard detection ──────────────────────────────────────

    def detect_wildcard(self, domain: str) -> Tuple[bool, List[str]]:
        wc_ips: set = set()
        for i in range(6):
            rand = f"wldcrd-{random.randint(100000, 999999)}-{i}.{domain}"
            try:
                ips = socket.gethostbyname_ex(rand)[2]
                wc_ips.update(ips)
            except Exception:
                pass
        return len(wc_ips) > 0, list(wc_ips)

    # ── Recursion / open resolver ───────────────────────────────

    def check_recursion(self, ns: str) -> bool:
        if not HAVE_DNS:
            return False
        try:
            q = dns.message.make_query("example.com", dns.rdatatype.A)
            q.flags |= dns.flags.RD
            r = dns.query.udp(q, ns, timeout=self.timeout)
            return bool(r.flags & dns.flags.RA)
        except Exception:
            return False

    def check_open_resolver(self, ns: str) -> bool:
        if not HAVE_DNS:
            return False
        try:
            td = (f"probe-{random.randint(10000, 99999)}"
                  f".owlsec-test.invalid")
            q  = dns.message.make_query(td, dns.rdatatype.A)
            q.flags |= dns.flags.RD
            r  = dns.query.udp(q, ns, timeout=self.timeout)
            return bool(r.answer)
        except Exception:
            return False

    # ── DNSSEC ──────────────────────────────────────────────────

    def check_dnssec(self, domain: str) -> bool:
        if not HAVE_DNS:
            return False
        try:
            ds = self._resolve(domain, "DS")
            if ds:
                return True
        except Exception:
            pass
        try:
            q = dns.message.make_query(
                domain, dns.rdatatype.A, want_dnssec=True)
        except Exception:
            return False
        for ns in self.dns_servers:
            try:
                response = dns.query.udp(q, ns, timeout=self.timeout)
            except Exception:
                continue
            if response.flags & dns.flags.AD:
                return True
        return False

    def authoritative_ns_ips(self, domain: str) -> List[str]:
        ips: List[str] = []
        answers = self._resolve(domain, "NS")
        if not answers:
            return ips
        for item in answers:
            host = str(getattr(item, "target", item)).rstrip(".")
            if not host:
                continue
            found: List[str] = []
            try:
                ipaddress.ip_address(host)
                found = [host]
            except ValueError:
                try:
                    infos = socket.getaddrinfo(
                        host, 53, type=socket.SOCK_DGRAM)
                except Exception:
                    infos = []
                for info in infos:
                    addr = info[4][0]
                    if addr not in found:
                        found.append(addr)
            for addr in found:
                if addr not in ips:
                    ips.append(addr)
        return ips

    def audit_nameservers(
        self, domain: str
    ) -> Tuple[List[str], List[str], List[str]]:
        ips = self.authoritative_ns_ips(domain)
        recursive: List[str] = []
        open_ips: List[str] = []
        for ip in ips:
            if self.check_recursion(ip):
                recursive.append(ip)
            if self.check_open_resolver(ip):
                open_ips.append(ip)
        return recursive, open_ips, ips

    def lookup_asn(self, ip: str) -> str:
        if not HAVE_DNS:
            return ""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ""
        if addr.version == 4:
            rev = ".".join(reversed(addr.exploded.split(".")))
            qname = rev + ".origin.asn.cymru.com"
        else:
            rev = dns.reversename.from_address(addr.exploded).to_text()
            suffix = ".ip6.arpa."
            if rev.endswith(suffix):
                rev = rev[: -len(suffix)]
            qname = rev + ".origin6.asn.cymru.com"
        answers = self._resolve(qname, "TXT")
        if not answers:
            return ""
        parts = [_rdata_text(item) for item in answers]
        return " | ".join(part for part in parts if part)

    def lookup_asn_for_records(
        self, records: Dict[str, List[DNSRecord]]
    ) -> Tuple[str, str]:
        ip = ""
        for rec in records.get("A", []):
            ip = rec.value
            break
        if not ip:
            for rec in records.get("AAAA", []):
                ip = rec.value
                break
        if not ip:
            return "", ""
        return self.lookup_asn(ip), ip

    # ── Zone transfer ───────────────────────────────────────────

    def zone_transfer(self, domain: str,
                      ns_records: List[DNSRecord]) -> Optional[List[str]]:
        if not HAVE_DNS:
            return None
        for ns_rec in ns_records:
            ns = ns_rec.value.rstrip(".")
            try:
                ns_ip = socket.gethostbyname(ns)
                zone  = dns.zone.from_xfr(
                    dns.query.xfr(ns_ip, domain, timeout=self.timeout))
                if zone:
                    out = []
                    for name, node in zone.nodes.items():
                        n = str(name)
                        if n != "@":
                            out.append(f"{n}.{domain}")
                    return out
            except Exception:
                continue
        return None

    # ── Subdomain brute-force ───────────────────────────────────

    def brute_subdomains(
        self,
        domain:      str,
        wordlist:    str,
        progress_cb: Optional[Callable] = None,
        wildcard_ips: List[str]         = None,
    ) -> Tuple[List[SubdomainInfo], List[SubdomainInfo]]:

        found: List[SubdomainInfo]    = []
        takeover: List[SubdomainInfo] = []
        wc_set = set(wildcard_ips or [])

        if not os.path.exists(wordlist):
            return found, takeover

        with open(wordlist, "r", errors="ignore") as fh:
            words = [ln.strip() for ln in fh if ln.strip()]

        total    = len(words)
        done_ctr = [0]
        found_lock = threading.Lock()

        def check(word: str) -> Optional[SubdomainInfo]:
            full   = f"{word}.{domain}"
            a_recs: List[str] = []
            aaaa_recs: List[str] = []
            cname: Optional[str] = None

            try:
                ans = self._resolve(full, "A")
                if ans:
                    a_recs = [str(r) for r in ans]
            except Exception:
                pass
            try:
                ans = self._resolve(full, "AAAA")
                if ans:
                    aaaa_recs = [str(r) for r in ans]
            except Exception:
                pass
            try:
                ans = self._resolve(full, "CNAME")
                if ans:
                    cname = str(ans[0])
            except Exception:
                pass

            with found_lock:
                done_ctr[0] += 1
                if progress_cb:
                    progress_cb(done_ctr[0], total)

            # Filter wildcard false-positives
            all_ips = set(a_recs + aaaa_recs)
            if all_ips and wc_set and all_ips.issubset(wc_set):
                return None

            if a_recs or aaaa_recs or cname:
                vuln, svc = (
                    self._check_takeover_enhanced(full, cname)
                    if cname else (False, "")
                )
                return SubdomainInfo(
                    subdomain=word,
                    full_domain=full,
                    ip=a_recs[0] if a_recs else "",
                    ipv6=aaaa_recs[0] if aaaa_recs else "",
                    cname=cname,
                    takeover_vuln=vuln,
                    takeover_svc=svc,
                )
            return None

        with concurrent.futures.ThreadPoolExecutor(
                max_workers=self.threads) as ex:
            for result in ex.map(check, words):
                if result:
                    found.append(result)
                    if result.takeover_vuln:
                        takeover.append(result)

        found.sort(key=lambda s: s.full_domain)
        return found, takeover

    # ── Takeover check ──────────────────────────────────────────

    def _check_takeover_enhanced(
        self, domain: str, cname: str
    ) -> Tuple[bool, str]:
        clow = cname.lower()
        for svc, sigs in TAKEOVER_SIGS.items():
            for sig in sigs:
                if sig in clow:
                    # HTTP body check
                    hints = TAKEOVER_BODY_HINTS.get(svc, [])
                    vuln  = self._http_takeover_probe(domain, hints)
                    if vuln:
                        return True, svc
        return False, ""

    def _fetch_body(self, url: str) -> Optional[str]:
        headers = {"User-Agent": f"OZone/{VERSION} owlsec.org"}
        try:
            if HAVE_REQUESTS and _requests:
                response = _requests.get(
                    url,
                    timeout=6,
                    allow_redirects=True,
                    headers=headers,
                    proxies={"http": None, "https": None},
                )
                return response.text[:2048]
            opener = _urllib_req.build_opener(_urllib_req.ProxyHandler({}))
            req = _urllib_req.Request(url, headers=headers)
            with opener.open(req, timeout=6) as resp:
                return resp.read(2048).decode("utf-8", errors="ignore")
        except Exception:
            return None

    def _http_takeover_probe(
        self, domain: str, hints: List[str]
    ) -> bool:
        needles = [hint.lower() for hint in hints if hint]
        if not needles:
            return False
        for scheme in ("https", "http"):
            body = self._fetch_body(f"{scheme}://{domain}")
            if body is None:
                continue
            low = body.lower()
            return any(needle in low for needle in needles)
        return False

    # ── Reverse DNS batch ───────────────────────────────────────

    def reverse_batch(self, ips: List[str]) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        if not HAVE_DNS:
            return out

        def _single(ip: str) -> Tuple[str, List[str]]:
            try:
                rev = dns.reversename.from_address(ip)
                ans = self._resolve(str(rev), "PTR")
                if ans:
                    return ip, [str(r) for r in ans]
            except Exception:
                pass
            return ip, []

        with concurrent.futures.ThreadPoolExecutor(
                max_workers=self.threads) as ex:
            for ip, names in ex.map(_single, ips):
                if names:
                    out[ip] = names
        return out

    # ── SPF / DMARC analysis ────────────────────────────────────

    def analyse_email_security(
        self, records: Dict[str, List[DNSRecord]]
    ) -> Tuple[Optional[SPFResult], Optional[DMARCResult]]:
        txt = records.get("TXT", [])
        spf   = EmailSecAnalyser.parse_spf(txt)
        dmarc_recs = records.get("_DMARC", records.get("DMARC", []))
        dmarc = EmailSecAnalyser.parse_dmarc(dmarc_recs)
        return spf, dmarc
