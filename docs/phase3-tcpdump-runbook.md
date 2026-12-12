# Phase 3 Runbook — Network Packet Capture (tcpdump)

**Goal:** capture DNS and HTTP traffic in my own lab, identify
anomalous DNS names and non-browser User-Agents, and save sanitized
evidence. Status: tooling ready, live capture pending.

**MITRE ATT&CK context:** T1071.004 DNS (application layer protocol),
T1071.001 Web Protocols. This phase is observation, not exploitation.

## Prerequisites
- My ThinkPad T14 running Fedora (or another Linux host I own)
- `tcpdump`, `dig`, `curl` installed:
  ```bash
  sudo dnf install -y tcpdump bind-utils curl git python3
  ```
- Permission to capture on that host/network (my own lab only)

## 1. Find the interface
```bash
ip -brief address
tcpdump -D
```

## 2. Start the capture (terminal 1)
```bash
mkdir -p evidence
sudo tcpdump -i any -nn -A -l 'udp port 53 or tcp port 80' \
  | tee evidence/capture-$(date -u +%Y%m%d-%H%M%S).txt
```
`-nn` avoids reverse lookups, `-A` shows ASCII payload (HTTP headers),
`-l` line-buffers so `tee` writes in real time.

Optional PCAP for Wireshark:
```bash
sudo tcpdump -i any -nn -w evidence/dns-http.pcap 'udp port 53 or tcp port 80'
```

## 3. Generate known traffic (terminal 2)
Only against public test names / my own hosts:
```bash
dig example.com
dig a-very-long-test-subdomain-for-lab-detection.example.net
curl -I http://example.com
curl -A "Mozilla/5.0" -I http://example.com
```
Stop the capture with `Ctrl+C` after about a minute.

## 4. Analyze
```bash
python3 scripts/analyze_capture.py evidence/capture-*.txt
python3 scripts/analyze_capture.py evidence/sample-tcpdump.txt --json
```
Expected flags: the long DNS name (medium) and `curl/` User-Agent
(low). A normal browser User-Agent should not flag.

## 5. Sanitize evidence before committing
- Remove or mask private IPs, hostnames, and any personal domains.
- Never commit a PCAP with credentials, cookies, or tokens.
- Keep only the lines that prove the finding.

## 6. Evidence checklist to mark Phase 3 complete
- [ ] Sanitized capture text in `evidence/`
- [ ] Analyzer output screenshot or text in `reports/`
- [ ] `reports/phase3-network-analysis.md` filled from the template:
      what was captured, findings, false positives, conclusion
- [ ] README roadmap Phase 3 checked, with date
