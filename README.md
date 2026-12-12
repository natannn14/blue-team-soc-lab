# Blue Team SOC Lab — Hardening, Vulnerability Management, Network Analysis & SIEM

Hands-on lab designed to simulate **Tier 1 SOC / Blue Team** workflows, covering automated Linux hardening (**CIS Controls**), vulnerability lifecycle management (**CVE/CVSS**), incident response documentation (**NIST SP 800-61**), network packet inspection, and SIEM alert triage mapped to **MITRE ATT&CK**.

> **Project Status:** In progress — Phases 1 and 2 (Linux baseline hardening, vulnerability triage documentation, and IR playbook) completed; Phases 3 and 4 (live `tcpdump` capture and Wazuh SIEM deployment) scheduled next.

## Architecture & Tooling
- **Automation & Hardening:** Python 3 (CIS security baseline auditing)
- **Vulnerability & Network Tooling:** Trivy Vulnerability Scanner and `tcpdump`
- **SIEM / XDR:** Wazuh (Single-Node via Docker)
- **Monitored Endpoints:** Ubuntu Server 24.04 LTS (Wazuh Agent + Auditd) & WSL Linux Environment

## How to Run

**Prerequisites:** Python 3.10+, Ubuntu Server 24.04 LTS (or WSL), `ufw` installed for the firewall check.

```bash
python3 scripts/audit_hardening.py
# JSON output for automation / SIEM ingestion
python3 scripts/audit_hardening.py --json
# Custom SSH config (for testing)
python3 scripts/audit_hardening.py --ssh-config /etc/ssh/sshd_config
```

The script exits with code `0` when every check passes and `1` when any check warns, so it can be used in CI or a scheduled audit.

**Example output:**

```text
=== Linux Hardening Audit Report | 2026-12-01 03:00:00 UTC ===
[PASS] CIS 5.2.10 - PermitRootLogin disabled (current=no)
[PASS] CIS 5.2.12 - PasswordAuthentication disabled (current=no)
[PASS] CIS 5.2.7 - MaxAuthTries <= 4 (current=3)
[PASS] Permissions on /etc/passwd (<= 0o644) (current=0o644)
[PASS] Permissions on /etc/shadow (<= 0o640) (current=0o640)
[PASS] Host Firewall (UFW) enabled (Status: active)
Summary: 6 PASS / 0 WARN out of 6 checks
```

**Evidence — Phase 1 hardening audit:**

![Linux hardening audit evidence](evidence/01-python-hardening-audit.png)

## Implementation Roadmap

- [x] **Phase 1 — Linux Hardening & Python Automation (`CIS Controls`)**
  - Published automated baseline verification script (`scripts/audit_hardening.py`) checking SSH parameters (`CIS 5.2.7`, `5.2.10`, `5.2.12`), `/etc/passwd` and `/etc/shadow` permissions, and `UFW` status, with execution evidence saved in `evidence/01-python-hardening-audit.png`.

- [x] **Phase 2 — Vulnerability Management (`CVE` / `CVSS`) & IR Playbook (`NIST SP 800-61`)**
  - Documented CVE prioritization methodology beyond raw CVSS scores (factoring asset exposure and active exploits) and remediation validation in `reports/cve-assessment.md`.
  - Created structured incident response playbook for SSH brute-force attacks (`MITRE ATT&CK T1110`) in `playbooks/ir-ssh-bruteforce.md`.

- [ ] **Phase 3 — Network Packet Capture & Inspection (`TCP/IP`, `DNS`, `HTTP`)**
  - Capture traffic with `tcpdump` to identify anomalous DNS queries and non-standard CLI *User-Agents* (`curl`), saving packet inspection evidence to `evidence/`.
  - Planned commands:
    ```bash
    sudo tcpdump -i any -n port 53 -w evidence/dns-capture.pcap
    sudo tcpdump -i any -A -n port 80 | grep -i "User-Agent"
    ```

- [ ] **Phase 4 — SIEM Deployment & Brute-Force Detection (`MITRE ATT&CK`)**
  - Deploy Wazuh single-node stack via Docker and onboard Linux agent.
  - Simulate invalid SSH authentication attempts (`T1110 - Brute Force`), reconstruct UTC timeline, and capture SIEM dashboard alert evidence.
  - Planned detection: more than 5 failed SSH logins from a single source IP within 5 minutes; see the proposed rule in `playbooks/ir-ssh-bruteforce.md`.

## Repository Structure
```text
blue-team-soc-lab/
├── README.md
├── LICENSE
├── .gitignore
├── scripts/
│   └── audit_hardening.py          # Python CIS baseline audit script
├── playbooks/
│   └── ir-ssh-bruteforce.md        # Incident response playbook (NIST SP 800-61)
├── reports/
│   └── cve-assessment.md           # CVE / CVSS vulnerability triage & validation
└── evidence/
    └── 01-python-hardening-audit.png
```
