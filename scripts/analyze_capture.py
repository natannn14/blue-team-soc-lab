#!/usr/bin/env python3
"""Analyze tcpdump text output for DNS and HTTP anomalies (Phase 3).

Usage:
    sudo tcpdump -i any -nn -A -l 'udp port 53 or tcp port 80' > capture.txt
    python3 scripts/analyze_capture.py capture.txt
    python3 scripts/analyze_capture.py evidence/sample-tcpdump.txt --json

Flags:
  - DNS queries with very long subdomains (possible DNS tunneling)
  - Non-browser HTTP User-Agents (curl, wget, python-requests, etc.)

This is a triage helper, not a verdict: every flag needs context
(who generated the traffic, was it expected, is the domain known).
"""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

DNS_RE = re.compile(r"\b(?:A|AAAA|CNAME|TXT|MX)\?\s+([A-Za-z0-9._-]+\.[A-Za-z]{2,})")
# tcpdump also prints queries like: 12345+ A? example.com. (29)
DNS_ALT_RE = re.compile(r"\+\s+(?:A|AAAA|CNAME|TXT|MX)\?\s+([A-Za-z0-9._-]+)")
UA_RE = re.compile(r"User-Agent:\s*(.+)", re.IGNORECASE)
HOST_RE = re.compile(r"^Host:\s*(.+)", re.IGNORECASE | re.MULTILINE)

SUSPICIOUS_UA_MARKERS = (
    "curl/",
    "wget",
    "python-requests",
    "python-urllib",
    "go-http-client",
    "powershell",
    "hydra",
    "nmap",
)


def analyze(text: str) -> dict:
    domains: list[str] = []
    for match in DNS_RE.finditer(text):
        domains.append(match.group(1).rstrip(".").lower())
    if not domains:
        for match in DNS_ALT_RE.finditer(text):
            domains.append(match.group(1).rstrip(".").lower())

    user_agents = [m.group(1).strip() for m in UA_RE.finditer(text)]
    hosts = [m.group(1).strip() for m in HOST_RE.finditer(text)]

    findings: list[dict] = []

    for domain in sorted(set(domains)):
        longest_label = max((len(part) for part in domain.split(".")), default=0)
        if len(domain) > 60 or longest_label > 40:
            findings.append(
                {
                    "type": "long_dns_name",
                    "severity": "medium",
                    "detail": domain,
                    "reason": "Very long DNS name can indicate tunneling or DGA; verify owner and purpose.",
                }
            )

    for ua in sorted(set(user_agents)):
        lowered = ua.lower()
        if any(marker in lowered for marker in SUSPICIOUS_UA_MARKERS):
            findings.append(
                {
                    "type": "non_browser_user_agent",
                    "severity": "low",
                    "detail": ua,
                    "reason": "CLI/script User-Agent over HTTP; confirm it was expected automation.",
                }
            )

    return {
        "dns_queries": dict(Counter(domains)),
        "http_hosts": dict(Counter(hosts)),
        "user_agents": dict(Counter(user_agents)),
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze tcpdump text output")
    parser.add_argument("capture", help="Path to tcpdump text output")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    args = parser.parse_args()

    path = Path(args.capture)
    if not path.exists():
        print(f"File not found: {path}", file=sys.stderr)
        return 2

    result = analyze(path.read_text(encoding="utf-8", errors="ignore"))

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    print("=== Capture Analysis ===")
    print(f"DNS queries: {sum(result['dns_queries'].values())} "
          f"({len(result['dns_queries'])} unique domains)")
    for domain, count in sorted(result["dns_queries"].items()):
        print(f"  {count:>3}  {domain}")
    print(f"HTTP hosts: {result['http_hosts'] or 'none'}")
    print(f"User-Agents: {result['user_agents'] or 'none'}")
    print(f"Findings: {len(result['findings'])}")
    for finding in result["findings"]:
        print(f"  [{finding['severity'].upper()}] {finding['type']}: "
              f"{finding['detail']}")
        print(f"      {finding['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
