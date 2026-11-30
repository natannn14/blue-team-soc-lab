# Blue Team SOC Lab — SIEM, Network Analysis, Vulnerability Management & Hardening

Hands-on lab designed to simulate **Tier 1 SOC / Blue Team** workflows, covering telemetry collection, alert triage mapped to **MITRE ATT&CK**, network packet inspection, vulnerability lifecycle management (**CVE/CVSS**), and automated Linux hardening (**CIS Controls**).

> **Project Status:** Active setup — core architecture defined; lab modules and evidence artifacts being published incrementally.

## Planned Architecture
- **SIEM / XDR:** Wazuh (Single-Node via Docker)
- **Monitored Endpoint:** Ubuntu Server 24.04 LTS (Wazuh Agent + Auditd)
- **Network & Vulnerability Tooling:** `tcpdump` and Trivy Vulnerability Scanner
- **Automation:** Python 3 (security baseline auditing)

## Scope & Implementation Roadmap

- [ ] **Module 1 — SIEM Deployment & Brute-Force Detection (MITRE ATT&CK)**
  - Deploy Wazuh single-node stack and onboard Linux agent.
  - Simulate invalid SSH authentication attempts (`T1110 - Brute Force`), reconstruct UTC timeline, and document response steps in `playbooks/ir-ssh-bruteforce.md` (**NIST SP 800-61**).

- [ ] **Module 2 — Network Packet Capture & Inspection (`TCP/IP`, `DNS`, `HTTP`)**
  - Capture traffic with `tcpdump` to identify anomalous DNS queries and non-standard CLI *User-Agents* (`curl`).

- [ ] **Module 3 — Vulnerability Management Lifecycle (`CVE` / `CVSS`)**
  - Run OS package scans using Trivy, prioritize findings by **CVSS** severity and asset exposure, apply patches, and validate remediation via rescan (`reports/cve-assessment.md`).

- [ ] **Module 4 — Linux Hardening & Python Automation (`CIS Controls`)**
  - Enforce SSH and `UFW` firewall baselines and publish automated verification script (`scripts/audit_hardening.py`).

## Repository Structure
```text
blue-team-soc-lab/
├── README.md
├── scripts/       # Python baseline audit automation
├── playbooks/     # Incident response playbooks (NIST SP 800-61)
├── reports/       # CVE / CVSS vulnerability triage & validation
└── evidence/      # Wazuh dashboard, tcpdump & CLI screenshots
