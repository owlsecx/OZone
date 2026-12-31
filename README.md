<h1 align="center">🦉 OZone</h1>

<p align="center"><b>DNS Enumeration & Zone Inspector</b><br/>
records · AXFR · subdomain brute-force · wildcard & takeover · DNSSEC · reverse DNS · SPF/DMARC · ASN</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-dnspython-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OZone/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Enumerate only domains you own or are explicitly permitted to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OZone is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OZone is a DNS reconnaissance suite. It resolves the full record set, attempts
AXFR zone transfers across every authoritative name server, brute-forces
subdomains (threaded, IPv6-aware), detects wildcard DNS, checks for dangling
subdomain takeovers, inspects DNSSEC, does reverse DNS over IPs and CIDRs,
audits open resolvers, analyses SPF and DMARC, and looks up ASN / network
ownership — rolling the email and DNS posture into an A–F grade with TXT / JSON /
HTML reports. Two scans of a domain can be compared. A check that got no answer is
reported as *not determined*, never as a finding.

---

## 💭 Why I built this

DNS is the first thing you map and the last thing anyone hardens. I wanted one
tool that goes from "what records exist" to "is this zone leaking over AXFR, can
it be taken over, is DNSSEC real, and does the SPF/DMARC actually stop spoofing"
— and grades the whole posture in a single run, interactively or from the CLI.

---

## ✨ Features

- **Records** — A/AAAA/CNAME/MX/TXT/NS/SOA/PTR/CAA/SRV and more, round-robin aware
- **Zone transfer (AXFR)** across all authoritative name servers
- **Subdomain brute-force** — threaded, rate-limited, IPv6, with live progress
- **Wildcard detection** and **subdomain-takeover** checks (CNAME signatures +
  optional HTTP fingerprinting via `requests`)
- **DNSSEC** inspection (DS record / AD flag)
- **Reverse DNS** over single IPs or CIDR ranges
- **Open-resolver** audit
- **SPF / DMARC** analysis with policy grading; DMARC and CAA of a parent domain
  are taken into account
- **ASN / network** ownership lookup
- **DNS posture card** — A–F grade across SPF, DMARC, DNSSEC, CAA, NS, AXFR
- **Comparison** — which records, checks, subdomains and grade changed since an
  earlier report
- **Exports** — TXT / JSON / HTML, with a report-directory selector
- Interactive menu-driven TUI and a non-interactive CLI (`--records`, `--card`,
  `--compare`)

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.9+ and [dnspython](https://pypi.org/project/dnspython/); optional [requests](https://pypi.org/project/requests/)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OZone` from the
[v2.0.0 release](https://github.com/owlsecx/OZone/releases/tag/v2.0.0):

```bash
chmod +x OZone
./OZone --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OZone.git
cd OZone
python3 -m ozone --help        # run in place
pip install .                  # or install the `OZone` command
```

---

## 🚀 Usage

```bash
OZone                                 # interactive menu
OZone --records example.com           # resolve records for one domain
OZone --card example.com              # grade the DNS/email posture (A–F)
OZone --records example.com -o ./out  # write the report to a directory
OZone --records example.com --dns 192.0.2.53               # ask your own DNS server
OZone --card example.com --baseline old.json               # and show what changed
OZone --compare old.json new.json                          # two saved reports
OZone --version
```

The comparison does not count new addresses as a change while they stay in the same
networks (/16, IPv6 /32): large hosters rotate them with every answer. The serial
number of the SOA record is ignored too.

With `-o` the comparison is written to the directory as well. Exit codes: `0` done,
`1` error, `2` wrong use, `3` the comparison found changes, `130` interrupted.

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ozone/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OZone.desktop
ozone/
ozone/__init__.py
ozone/__main__.py
ozone/action_bruteforce.py
ozone/action_card.py
ozone/action_compare.py
ozone/action_export.py
ozone/action_fullscan.py
ozone/action_outputdir.py
ozone/action_records.py
ozone/action_reverse.py
ozone/action_security.py
ozone/action_zone.py
ozone/banner.py
ozone/colour_design_system.py
ozone/compare.py
ozone/display_helpers.py
ozone/domain_check.py
ozone/email_sec.py
ozone/engine.py
ozone/entry_point.py
ozone/help_screen.py
ozone/helpers.py
ozone/htmlkit.py
ozone/identity_constants.py
ozone/main_menu.py
ozone/menu_input.py
ozone/models.py
ozone/optional_deps.py
ozone/output_dir.py
ozone/rate_limiter.py
ozone/report_savers.py
ozone/results_printer.py
ozone/session_state.py
ozone/takeover_signatures.py
```

---

## 🔍 Transparency

OZone is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses the Python standard library plus dnspython (requests optional).
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OZone/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
