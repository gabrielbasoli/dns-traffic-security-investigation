# SOC Investigation Report — DNS Behavioral Analysis

**Date:** 2026-12-14  
**Case type:** Educational simulation  
**Disposition:** Expected test activity; no confirmed compromise.

## Executive summary
Three DNS behaviors were deliberately generated and investigated using Wireshark: repeated NXDOMAIN responses, unusually long query names and direct use of external DNS resolvers. Each behavior can warrant investigation in an enterprise environment, but none independently proves malicious activity.

## Finding 1 — Repeated NXDOMAIN responses
**Evidence:** 10-dns-nxdomain-pattern-analysis.pcapng; display filter `dns.flags.rcode == 3`.

The broad filter displayed 21 negative responses, including repeated A/AAAA lookups for reserved invalid names and unrelated reverse PTR lookups. The selected packet was a PTR response, not one of the simulated forward lookups. The count therefore must not be interpreted as 21 unique suspicious domains.

**Security relevance:** High rates of failed lookups may indicate domain generation algorithms, misconfiguration or ordinary application behavior.

**Triage:** Group by client and time window, count distinct queried names, separate PTR traffic and correlate with endpoint process and DNS logs.

## Finding 2 — Long DNS query names
**Evidence:** 11-dns-long-query-analysis.pcapng.

A synthetic alphanumeric name under teste.invalid produced four A/AAAA queries. The initial length-only filter also matched a legitimate IPv6 reverse lookup. Excluding PTR records reduced that particular false positive.

```text
dns.flags.response == 0 && len(dns.qry.name) > 40 && dns.qry.type != 12
```

**Security relevance:** Long or encoded-looking names can be associated with DNS tunneling, but also occur in legitimate services. The 40-character threshold is a lab heuristic, not a validated production rule. No actual tunnel or exfiltration was demonstrated.

**Triage:** Inspect query frequency, label structure, domain reputation, record types, response sizes and originating process. Avoid excluding PTR globally without considering detection requirements.

## Finding 3 — Direct public resolver use
**Evidence:** 12-dns-unauthorized-server-analysis.pcapng.

The client intentionally queried Google Public DNS (8.8.8.8) and Cloudflare (1.1.1.1). Six outbound queries were displayed, including PTR and A/AAAA requests. Both public resolvers and the local resolver returned the same set of example.com addresses. An initial timeout occurred during the Google resolver test, but resolution subsequently succeeded.

**Security relevance:** Direct external DNS may bypass enterprise monitoring or filtering if policy requires an approved internal resolver. No such policy was established in this home lab, so the filename's term 'unauthorized' describes a hypothetical enterprise scenario only.

**Triage:** Verify approved resolver inventory, inspect endpoint configuration and firewall logs, and compare query destinations with policy. Consider encrypted DNS visibility separately.

## Recommended defensive actions
- Establish normal DNS activity baselines per endpoint.
- Monitor unusual failure rates and query characteristics with contextual thresholds.
- Enforce approved resolvers where organizational policy requires them.
- Correlate DNS alerts with endpoint and network telemetry before escalation.
- Preserve original evidence privately; redact MAC addresses, public client IPs, local identifiers and unrelated traffic from public copies.

## Final assessment
All three patterns were generated intentionally for training. No malware, command-and-control channel, data theft or unauthorized access was confirmed. No containment action was warranted. This public report summarizes documented lab observations; original captures and screenshots are retained privately.
