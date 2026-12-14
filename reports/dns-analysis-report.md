# DNS Technical Analysis Report

**Date:** 2026-12-14  
**Environment:** Windows / Wireshark / Ethernet  
**Scope:** Controlled DNS queries and packet inspection.

## 1. Baseline and protocol analysis
The client used a private IPv4 network and an IPv6 link-local DNS resolver. DNS exchanges were observed over UDP port 53. In one example.com transaction, frames 3906 and 3907 shared transaction ID 0x0002; the query had QR=0 and the response QR=1. RD=1 requested recursion, RA=1 advertised availability, AA=0 indicated a non-authoritative response, and RCODE=0 indicated success. The response contained two A records and arrived in approximately 12.2 ms. Source and destination ports were reversed between query and response.

Observed example.com addresses: 104.20.23.154, 172.66.147.243, 2606:4700:10::6814:179a and 2606:4700:10::ac42:93f3. DNS answers may change over time.

## 2. Capture inventory and observations
All names below correspond to the final local capture inventory. Findings are based on observed lab outputs; this public report retains the documented observations rather than asserting a complete independent packet audit.

| Capture | Observation |
|---|---|
| 01-dns-baseline-capture.pcapng | A/AAAA resolution and DNS header correlation. |
| 02-dns-cname-microsoft-analysis.pcapng | www.microsoft.com returned www.microsoft.com-c-3.edgekey.net; response interval approximately 13.23 ms. |
| 03-dns-txt-truncation-investigation.pcapng | TXT/truncation investigation recorded; exact flags and results require capture review. |
| 04-dns-tcp-resolver-comparison.pcapng | TCP/resolver comparison recorded; transport details require capture review. |
| 05-dns-ptr-cloudflare-analysis.pcapng | Cloudflare reverse DNS lookup investigated. |
| 06-dns-ns-record-analysis.pcapng | Four Google NS records and eight additional A/AAAA records; approximately 16.39 ms. |
| 07-dns-nxdomain-analysis.pcapng | nonexistent-domain.invalid returned RCODE 3. |
| 08-dns-servfail-analysis.pcapng | dnssec-failed.org queried via 8.8.8.8 returned RCODE 2. |
| 09-dns-refused-analysis.pcapng | ns1.google.com refused an example.com A query. |
| 10-dns-nxdomain-pattern-analysis.pcapng | Repeated invalid-domain responses; broad filter displayed 21 packets including PTR responses. |
| 11-dns-long-query-analysis.pcapng | Four long-name A/AAAA queries matched the refined filter. |
| 12-dns-unauthorized-server-analysis.pcapng | Direct queries to 8.8.8.8 and 1.1.1.1; six queries displayed including PTR. |

## 3. DNS error analysis
| RCODE | Meaning | Interpretation |
|---|---|---|
| 0 | NOERROR | Query processed without DNS protocol error. |
| 2 | SERVFAIL | Resolver could not complete resolution. The test domain is intended to exercise DNSSEC validation failure; the response alone does not establish the precise internal cause. |
| 3 | NXDOMAIN | Requested name does not exist. |
| 5 | REFUSED | Server declined the query. The observed authoritative server did not offer recursion for the unrelated domain. |

The REFUSED capture screenshot initially selected a successful PTR response (frame 290), not the refused response. Frames 292 and 295 were labeled Refused in the packet list. The detailed response should be verified against the original capture.

## 4. Reproducible display filters
```text
dns
dns.qry.name == "example.com"
dns.qry.type == 5
dns.qry.type == 2
dns.flags.rcode == 3
dns.flags.rcode == 2
dns.flags.rcode == 5
dns.flags.response == 0 && len(dns.qry.name) > 40 && dns.qry.type != 12
dns.flags.response == 0 && (ip.dst == 8.8.8.8 || ip.dst == 1.1.1.1)
```

## 5. Conclusion
The observed transactions demonstrate normal DNS resolution, multiple record types and controlled error conditions. The analysis is limited to the documented tests and does not establish the security of the entire network. Original packet captures and screenshots are withheld from this public edition.
