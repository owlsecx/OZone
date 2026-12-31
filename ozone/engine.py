from __future__ import annotations

from urllib import error as _urllib_err
from urllib import request as _urllib_req
import concurrent.futures
import ipaddress
import os
import random
import re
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
    BODY_LIMIT   = 65536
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
        self.cancelled   = False
        self.begin()
        self._resolver: Optional[Any] = None
        self._lock_setup = threading.Lock()
        self._setup_resolver()

    def begin(self) -> None:
        """Forget what the previous scan left open."""
        self.unanswered: set         = set()   # (name, type) without any answer
        self.nonexistent: set        = set()   # names the DNS says do not exist
        self.undetermined: List[str] = []      # checks without a result
        self.axfr: Dict[str, str]    = {}      # name server -> open / refused / no answer
        self.silent_ns: List[str]    = []
        self.cancelled               = False

    def _open_point(self, what: str) -> None:
        if what not in self.undetermined:
            self.undetermined.append(what)

    def _pool(self, function: Callable, items: List[Any],
              workers: int = 0) -> List[Any]:
        """Run in parallel; Ctrl+C drops what has not started yet."""
        ex = concurrent.futures.ThreadPoolExecutor(
            max_workers=workers or self.threads)
        try:
            out = list(ex.map(function, items))
        except BaseException:
            self.cancelled = True
            ex.shutdown(wait=False, cancel_futures=True)
            raise
        ex.shutdown()
        return out

    def _setup_resolver(self) -> None:
        if not HAVE_DNS:
            return
        with self._lock_setup:
            self._resolver                = dns.resolver.Resolver(configure=False)
            self._resolver.nameservers    = self.dns_servers
            self._resolver.timeout        = self.timeout
            self._resolver.lifetime       = self.timeout * 2

    def set_dns_servers(self, servers: List[str]) -> None:
        try:
            for server in servers:
                ipaddress.ip_address(server)
        except ValueError as exc:
            raise ValueError(f"not an IP address: {server}") from exc
        self.dns_servers = servers
        self._setup_resolver()
        self.begin()

    # ── Resolve with retry ──────────────────────────────────────

    def _resolve(self, domain: str, rtype: str) -> Optional[Any]:
        """Answer, or None. A question nobody answered is kept in `unanswered`."""
        if not HAVE_DNS or not self._resolver:
            return None
        for attempt in range(self.retries):
            if self.cancelled:
                return None
            try:
                self.rate.acquire()
                return self._resolver.resolve(domain, rtype)
            except dns.resolver.NXDOMAIN:
                self.nonexistent.add(domain)
                return None
            except dns.resolver.NoAnswer:
                return None
            except dns.resolver.Timeout:
                if attempt < self.retries - 1:
                    time.sleep(0.3 * (attempt + 1))
            except Exception:
                continue
        self.unanswered.add((domain, rtype))
        return None

    def _own(self, domain: str, rtype: str) -> Optional[Any]:
        """Answer that belongs to the name itself, not to the target of an alias."""
        ans = self._resolve(domain, rtype)
        if ans and str(ans.canonical_name).rstrip(".").lower() != domain:
            return None
        return ans

    def _records(self, answers: Any, rtype: str, source: str = "") -> List[DNSRecord]:
        ttl = answers.rrset.ttl if answers.rrset is not None else None
        return [DNSRecord(type=rtype, value=str(a.exchange), ttl=ttl,
                          priority=int(a.preference), source=source)
                if rtype == "MX" else
                DNSRecord(type=rtype, value=_rdata_text(a), ttl=ttl, source=source)
                for a in answers]

    @staticmethod
    def _parents(domain: str) -> List[str]:
        labels = domain.split(".")
        return [".".join(labels[i:]) for i in range(1, len(labels) - 1)]

    # ── All record types ────────────────────────────────────────

    def resolve_all(self, domain: str) -> Dict[str, List[DNSRecord]]:
        records: Dict[str, List[DNSRecord]] = {}

        def ask(rtype: str) -> Optional[Any]:
            if rtype in ("NS", "SOA"):
                return self._own(domain, rtype)
            return self._resolve(domain, rtype)

        kinds = self.RECORD_TYPES
        for rtype, answers in zip(kinds, self._pool(ask, kinds, len(kinds))):
            if answers:
                records[rtype] = self._records(answers, rtype)
            elif (domain, rtype) in self.unanswered:
                self._open_point(rtype)
        if not self.exists(domain, records) or self.no_answer():
            return records
        # CAA and DMARC of a parent apply to the names below it
        if "CAA" not in records and "CAA" not in self.undetermined:
            for name in self._parents(domain):
                ans = self._resolve(name, "CAA")
                if ans:
                    records["CAA"] = self._records(ans, "CAA", name)
                    break
                if (name, "CAA") in self.unanswered:
                    self._open_point("CAA")
                    break
        for name in [domain] + self._parents(domain):
            ans = self._resolve(f"_dmarc.{name}", "TXT")
            if (f"_dmarc.{name}", "TXT") in self.unanswered:
                self._open_point("DMARC")
                break
            found = self._records(ans, "_DMARC", "" if name == domain else name) if ans else []
            if found and (name == domain or any(
                    f.value.lower().startswith("v=dmarc1") for f in found)):
                records["_DMARC"] = found
            if any(f.value.lower().startswith("v=dmarc1") for f in found):
                break
        return records

    def exists(self, domain: str, records: Dict[str, List[DNSRecord]]) -> bool:
        return bool(records) or domain not in self.nonexistent

    def no_answer(self) -> bool:
        """No record type at all could be asked."""
        return all(kind in self.undetermined for kind in self.RECORD_TYPES)

    def zone_of(self, domain: str) -> str:
        for name in [domain] + self._parents(domain):
            if self._own(name, "SOA"):
                return name
        return ""

    # ── Wildcard detection ──────────────────────────────────────

    def detect_wildcard(self, domain: str) -> Tuple[bool, List[str]]:
        names = [f"wldcrd-{random.randint(100000, 999999)}-{i}.{domain}"
                 for i in range(6)]
        jobs = [(name, rtype) for name in names for rtype in ("A", "AAAA")]
        wc_ips: set = set()
        for ans in self._pool(lambda job: self._resolve(*job), jobs, len(jobs)):
            wc_ips.update(str(a) for a in ans or [])
        if not wc_ips and all(job in self.unanswered for job in jobs):
            self._open_point("wildcard")
        return len(wc_ips) > 0, sorted(wc_ips)

    # ── Recursion / open resolver ───────────────────────────────

    def probe_name_server(self, ns: str, domain: str) -> Optional[Tuple[bool, bool]]:
        """(offers recursion, answers for foreign names), or None without an answer.

        The foreign name must exist, and the server must not be in charge of
        it itself: such an answer carries the AA flag."""
        foreign = "example.com" if not f".{domain}".endswith(".example.com") else "iana.org"
        for _ in range(2):
            try:
                q = dns.message.make_query(foreign, dns.rdatatype.A)
                q.flags |= dns.flags.RD
                r = dns.query.udp(q, ns, timeout=self.timeout)
            except dns.exception.Timeout:
                continue
            except Exception:
                return None
            recursion = bool(r.flags & dns.flags.RA)
            return recursion, bool(recursion and r.answer
                                   and not r.flags & dns.flags.AA)
        return None

    # ── DNSSEC ──────────────────────────────────────────────────

    def check_dnssec(self, domain: str) -> bool:
        if not HAVE_DNS:
            return False
        if self._resolve(domain, "DS"):
            return True
        q = dns.message.make_query(
            domain, dns.rdatatype.A, want_dnssec=True)
        answered = False
        for ns in self.dns_servers:
            try:
                response = dns.query.udp(q, ns, timeout=self.timeout)
            except Exception:
                continue
            if response.flags & dns.flags.AD:
                return True
            if response.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                answered = True
        if not answered or (domain, "DS") in self.unanswered:
            self._open_point("DNSSEC")
        return False

    def _host_ips(self, host: str) -> List[str]:
        ips: List[str] = []
        for rtype in ("A", "AAAA"):
            ips += [str(a) for a in self._resolve(host, rtype) or []]
        return ips

    def authoritative_ns_ips(self, domain: str) -> List[str]:
        answers = self._own(domain, "NS")
        hosts = [str(item.target).rstrip(".") for item in answers or []]
        ips = [ip for found in self._pool(self._host_ips, hosts) for ip in found]
        if (domain, "NS") in self.unanswered or (hosts and not ips):
            self._open_point("name servers")
        return list(dict.fromkeys(ips))

    def audit_nameservers(
        self, domain: str
    ) -> Tuple[List[str], List[str], List[str]]:
        ips = self.authoritative_ns_ips(domain)
        found = dict(zip(ips, self._pool(
            lambda ip: self.probe_name_server(ip, domain), ips)))
        self.silent_ns = [ip for ip in ips if found[ip] is None]
        if ips and len(self.silent_ns) == len(ips):
            self._open_point("name servers")
        recursive = [ip for ip in ips if found[ip] and found[ip][0]]
        open_ips = [ip for ip in ips if found[ip] and found[ip][1]]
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
        """Names of the zone if a server hands it out; `axfr` has every server."""
        if not HAVE_DNS:
            return None

        def ask(ns: str) -> Tuple[str, Optional[set]]:
            state = "no answer"
            for ns_ip in self._host_ips(ns):
                try:
                    zone = dns.zone.from_xfr(
                        dns.query.xfr(ns_ip, domain, timeout=self.timeout))
                    return "open", {domain if str(n) == "@" else f"{n}.{domain}"
                                    for n in zone.nodes}
                except ConnectionRefusedError:
                    state = "refused"
                except (dns.exception.Timeout, OSError):
                    continue
                except Exception:
                    state = "refused"
            return state, None

        hosts = list(dict.fromkeys(rec.value.rstrip(".") for rec in ns_records))
        names: set = set()
        for host, (state, found) in zip(hosts, self._pool(ask, hosts)):
            self.axfr[host] = state
            names |= found or set()
        if hosts and all(s == "no answer" for s in self.axfr.values()):
            self._open_point("AXFR")
        return sorted(names) if "open" in self.axfr.values() else None

    # ── Subdomain brute-force ───────────────────────────────────

    @staticmethod
    def _words(lines: Any, domain: str) -> List[str]:
        """Usable names of a word list, each once; full names are shortened."""
        out: Dict[str, None] = {}
        for line in lines:
            word = line.strip().lower().strip(".")
            if word.endswith("." + domain):
                word = word[: -len(domain) - 1]
            if len(word) + len(domain) < 253 and re.fullmatch(
                    r"(?:[a-z0-9_-]{1,63}\.)*[a-z0-9_-]{1,63}", word):
                out[word] = None
        return list(out)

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

        if not os.path.isfile(wordlist):
            return found, takeover

        with open(wordlist, "r", errors="ignore") as fh:
            words = self._words(fh, domain)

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
                if progress_cb and not self.cancelled:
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

        for result in self._pool(check, words):
            if result:
                found.append(result)
                if result.takeover_vuln:
                    takeover.append(result)
        lost = {name for name, _ in self.unanswered} & {f"{w}.{domain}" for w in words}
        if lost:
            self._open_point(f"{len(lost)} of {len(words)} names of the word list")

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
                    stream=True,
                )
                with response:
                    data = b""
                    for part in response.iter_content(8192):
                        data += part
                        if len(data) >= self.BODY_LIMIT:
                            break
                return data.decode("utf-8", errors="ignore")
            opener = _urllib_req.build_opener(_urllib_req.ProxyHandler({}))
            req = _urllib_req.Request(url, headers=headers)
            try:
                resp = opener.open(req, timeout=6)
            except _urllib_err.HTTPError as exc:    # the page of an error counts too
                resp = exc
            with resp:
                return resp.read(self.BODY_LIMIT).decode("utf-8", errors="ignore")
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
        if not HAVE_DNS:
            return {}

        def _single(ip: str) -> List[str]:
            rev = dns.reversename.from_address(ip).to_text()
            ans = self._resolve(rev, "PTR")
            if (rev, "PTR") in self.unanswered:
                self.reverse_lost.append(ip)
            return [str(r) for r in ans or []]

        self.reverse_lost: List[str] = []
        names = self._pool(_single, ips)
        if self.reverse_lost:
            self._open_point(f"{len(self.reverse_lost)} of {len(ips)} addresses")
        return {ip: found for ip, found in zip(ips, names) if found}

    # ── SPF / DMARC analysis ────────────────────────────────────

    def analyse_email_security(
        self, records: Dict[str, List[DNSRecord]]
    ) -> Tuple[Optional[SPFResult], Optional[DMARCResult]]:
        txt = records.get("TXT", [])
        spf   = EmailSecAnalyser.parse_spf(txt)
        dmarc_recs = records.get("_DMARC", records.get("DMARC", []))
        dmarc = EmailSecAnalyser.parse_dmarc(dmarc_recs)
        return spf, dmarc
