# Blue Team SOC Lab

**SOC Analyst (Tier 1) · Blue Team · SIEM · Incident Response · Linux Hardening**

![CI](https://github.com/natannn14/blue-team-soc-lab/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.12-blue)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110-red)
![NIST](https://img.shields.io/badge/NIST-SP%20800--61-green)
![CIS](https://img.shields.io/badge/CIS-Controls-orange)

Hands-on lab that simulates **Tier 1 SOC / Blue Team** work: automated
Linux hardening, vulnerability triage beyond raw CVSS, and detection
and response documentation for SSH brute-force attacks.

> **In 30 seconds:** I built a tested Python CIS hardening audit,
> prioritized real CVEs by exposure and exploit availability (not just
> CVSS), and wrote a NIST-based IR playbook with a proposed Wazuh
> detection rule mapped to MITRE ATT&CK T1110, and captured live DNS/HTTP
> traffic on my Fedora ThinkPad, flagging a long DNS name and a curl
> User-Agent. Phase 4 Wazuh deployment is next.

**Author:** [Natã Borges](https://github.com/natannn14) · Goiânia, Brazil ·
Computer Engineering, IF Goiano · Targeting SOC / Blue Team roles

## Skills Demonstrated

| Skill | Evidence in this repo |
| :--- | :--- |
| Linux hardening (CIS Controls) | `scripts/audit_hardening.py`, `evidence/01-python-hardening-audit.png` |
| Python automation and testing | `tests/` (11 unit tests) |
| Vulnerability management (CVE/CVSS) | `reports/cve-assessment.md` |
| Incident response (NIST SP 800-61) | `playbooks/ir-ssh-bruteforce.md` |
| Detection engineering (MITRE ATT&CK) | `detections/` — rule, test case, false-positive tuning |
| Log analysis | `evidence/sample-auth.log`, timeline in the playbook |
| Network analysis (tcpdump) | Live Fedora capture 2026-12-12: `reports/phase3-network-analysis.md`, `evidence/phase3-capture-summary.txt` |
| SIEM deployment (Wazuh) | `docs/phase4-wazuh-runbook.md`, `detections/` (live deployment pending) |
| Technical communication | This README, `docs/interview-walkthrough.md` |

## Case Studies

### 1. Linux Hardening Audit — CIS Controls
- **Problem:** SSH and file-permission misconfigurations are a common
  entry point, and manual checks do not scale or repeat reliably.
- **What I built:** Python script (stdlib only) checking
  `PermitRootLogin`, `PasswordAuthentication` and `MaxAuthTries`
  (CIS 5.2.10, 5.2.12, 5.2.7), `/etc/passwd` and `/etc/shadow`
  permissions, and UFW status. PASS/WARN output, summary, JSON mode,
  exit code for automation, and unit tests.
- **Judgment call:** `PermitRootLogin prohibit-password` counts as a
  pass, because key-only root login is secure. `Match` blocks are not
  treated as global defaults.
- **Evidence:** screenshot below, tests in `tests/`.

![Linux hardening audit evidence](evidence/01-python-hardening-audit.png)

### 2. Vulnerability Triage — Beyond CVSS
- **Problem:** patching by CVSS score alone wastes the window on the
  wrong finding first.
- **Finding:** CVE-2024-5535 (CVSS 9.1, public PoC, internet-facing)
  prioritized **P1 immediate**; CVE-2023-5363 (CVSS 7.5, internal,
  no active exploit) as **P2** for the maintenance window.
- **Remediation & validation:** base-image upgrade and post-patch
  rescan with Trivy confirming 0 HIGH / 0 CRITICAL remaining.
- **Evidence:** `reports/cve-assessment.md`, with reproduce commands.

### 3. SSH Brute-Force Detection & Response — T1110
- **Problem:** credential guessing against SSH is constant background
  noise until one password works.
- **Detection:** more than 5 failed logins from one IP in 5 minutes,
  proposed as a Wazuh rule in `detections/`, tested against a sample
  log, with false positives (NAT, scanners, stale keys) documented.
- **Response:** NIST SP 800-61 playbook covering triage (did any login
  succeed?), containment, eradication, recovery, and lessons learned.
- **Evidence:** `playbooks/ir-ssh-bruteforce.md`,
  `evidence/sample-auth.log`.

## Framework Mapping

| Item | Framework | Reference |
| :--- | :--- | :--- |
| SSH brute-force | MITRE ATT&CK | TA0006 Credential Access / T1110 Brute Force |
| Incident response | NIST SP 800-61 Rev. 2 | Preparation → Detection → Containment → Eradication → Lessons Learned |
| Linux baseline | CIS Controls | 5.2.7, 5.2.10, 5.2.12 |
| Vulnerability priority | CVE / CVSS v3 + context | Exposure and exploit availability over score alone |

## Architecture

```mermaid
flowchart LR
    A[ThinkPad T14<br/>Linux endpoint + Wazuh Agent] -->|auth.log, port 1514| B[PC - Wazuh SIEM<br/>Manager + Indexer + Dashboard<br/>Phase 4 - planned]
    C[Python CIS Audit] --> A
    D[Trivy Scanner] --> E[CVE Triage Report]
    B --> F[Alert: T1110<br/>5 failures / 5 min]
    F --> G[IR Playbook<br/>NIST SP 800-61]
```

## How to Run

**Prerequisites:** Python 3.10+. No external dependencies.
Ubuntu Server 24.04 LTS (or WSL) and `ufw` for the firewall check.

```bash
python3 scripts/audit_hardening.py          # human-readable report
python3 scripts/audit_hardening.py --json   # JSON for automation
make test                                   # 11 unit tests
```

Exit code is `0` when every check passes and `1` when any check warns.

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

## Roadmap

- [x] **Phase 1 — Linux Hardening & Python Automation (CIS Controls)**
- [x] **Phase 2 — Vulnerability Management (CVE/CVSS) & IR Playbook (NIST SP 800-61)**
- [x] **Phase 3 — Network Packet Capture (`tcpdump`, DNS/HTTP inspection)**
  Completed 2026-12-12 on the Fedora ThinkPad: 80 packets, 31 DNS
  queries, 2 expected findings (long DNS name, curl User-Agent).
  Sanitized evidence in `reports/phase3-network-analysis.md`.
- [ ] **Phase 4 — Wazuh SIEM Deployment & Brute-Force Detection (T1110)**
  Tooling ready: official single-node runbook in
  `docs/phase4-wazuh-runbook.md` (needs 4 cores / 8 GB RAM / 50 GB).
  Planned topology: Wazuh server on my PC, agent on my ThinkPad
  T14 (16 GB RAM), so the SIEM is separate from the monitored
  endpoint, like a real SOC. Live deployment pending.

## Repository Structure

```text
blue-team-soc-lab/
├── README.md
├── LICENSE
├── Makefile
├── scripts/
│   ├── audit_hardening.py
│   ├── analyze_capture.py
│   └── simulate_ssh_failures.sh
├── tests/
├── detections/
│   ├── README.md
│   └── wazuh-ssh-bruteforce.xml
├── playbooks/ir-ssh-bruteforce.md
├── reports/cve-assessment.md
├── docs/
│   ├── interview-walkthrough.md
│   ├── phase3-tcpdump-runbook.md
│   └── phase4-wazuh-runbook.md
└── evidence/
    ├── 01-python-hardening-audit.png
    ├── sample-auth.log
    └── sample-tcpdump.txt
```

## Ethics & Scope

All activity is in my own lab. Sample logs use TEST-NET documentation
addresses (RFC 5737). No third-party systems were tested.

## Limitations

Wazuh Phase 4 not yet deployed live; detection rules are lab-tested, not production-tuned.
