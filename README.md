# DNS Traffic Analysis & Security Investigation

A hands-on cybersecurity lab focused on DNS packet analysis, troubleshooting and SOC-style triage using Wireshark and Windows nslookup.

## Objectives
- Establish a normal DNS traffic baseline and correlate queries with responses.
- Examine DNS headers, resource records, UDP/TCP behavior and response codes.
- Investigate simulated suspicious patterns and compare DNS resolvers.

## Environment
Windows, Ethernet, Wireshark, Command Prompt (nslookup), local DNS resolver, Google Public DNS and Cloudflare DNS. Tests used public example domains and reserved `.invalid` names.

## Findings
- A and AAAA queries for example.com returned two IPv4 and two IPv6 addresses.
- CNAME lookup for www.microsoft.com returned an edgekey.net alias.
- PTR resolution was investigated using Cloudflare DNS.
- NS lookup for google.com returned four name servers and additional address records.
- NXDOMAIN, SERVFAIL and REFUSED responses were observed in controlled tests.
- Repeated nonexistent names, long query names and direct public resolver queries were generated for defensive analysis. These are indicators for triage, not proof of compromise.

## Repository structure
```text
reports/
  dns-analysis-report.md
  soc-investigation-report.md
README.md
```

## Reports
- [DNS technical analysis](reports/dns-analysis-report.md)
- [SOC investigation](reports/soc-investigation-report.md)

## Skills demonstrated
Packet inspection, DNS troubleshooting, display filtering, query/response correlation, baseline comparison, evidence handling and security alert triage.

## Scope and limitations
This is an educational lab, not a confirmed incident. Original captures and screenshots are retained privately and are not included in this public repository. TXT truncation and TCP comparison captures require further verification before detailed conclusions are published. No real tunneling or data exfiltration was performed. Public resolver use was intentional; no actual organizational policy violation was established.

## References
- RFC 1034 and RFC 1035 — DNS concepts and implementation.
- RFC 2308 — Negative caching of DNS queries.
- RFC 4033 — DNS Security introduction and requirements.
- RFC 7766 — DNS transport over TCP.
- [Wireshark DNS display filter reference](https://www.wireshark.org/docs/dfref/d/dns.html)
