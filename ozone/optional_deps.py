from __future__ import annotations

# ═══════════════════════════════════════════════════════════════════
#   OPTIONAL DEPENDENCIES
# ═══════════════════════════════════════════════════════════════════
# dnspython is required for live DNS work; requests is optional and
# only enhances subdomain-takeover HTTP checks. Both degrade cleanly:
# callers guard on HAVE_DNS / HAVE_REQUESTS. `dns` / `_requests` are
# bound to None on failure so `from .optional_deps import dns` is safe.

try:
    import dns.resolver
    import dns.zone
    import dns.query
    import dns.reversename
    import dns.flags
    import dns.rcode
    import dns.rdatatype
    import dns.message
    import dns.exception
    HAVE_DNS = True
    DNS_VERSION = dns.__version__ if hasattr(dns, "__version__") else "?"
except ImportError:
    dns          = None
    HAVE_DNS     = False
    DNS_VERSION  = None

try:
    import requests as _requests
    HAVE_REQUESTS = True
except ImportError:
    _requests     = None
    HAVE_REQUESTS = False
