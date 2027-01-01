# Blue Team SOC Lab

**SOC Analyst (Tier 1) · Blue Team · SIEM · Incident Response · Linux Hardening**

![CI](https://github.com/natannn14/blue-team-soc-lab/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.12-blue)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110-red)
![NIST](https://img.shields.io/badge/NIST-SP%20800--61r3%20mapping-green)

## 🔴 A real brute force, detected and blocked

On 2026-12-16, on my home server, Wazuh detected an SSH brute force on the 5th
failed login and Active Response blocked the attacker. The screenshot records
that run. The live dashboard is not up as a public service.

**What you can run:** the offline replay of the detection and triage, in
[GitHub Codespaces](https://codespaces.new/natannn14/blue-team-soc-lab) or with
`make demo`. It needs no Wazuh server and does not block anything.

[![Live dashboard after a real run: 10 attempts, 5 reached SSH, 5 dropped at the firewall](evidence/phase5-live-dashboard.png)](evidence/phase5-live-dashboard.png)

How it is built: [`lab/`](lab/)

---

Hands-on lab that simulates **Tier 1 SOC / Blue Team** work: automated
Linux hardening, vulnerability triage beyond raw CVSS, and detection
and response documentation for SSH brute-force attacks.

> **In 30 seconds:** I built a tested Python Linux hardening audit,
> practiced CVE prioritization by exposure and exploit availability (not just
> CVSS), wrote an IR playbook on NIST incident response phases, captured live DNS/HTTP
> traffic on my Fedora ThinkPad, flagging a long DNS name and a curl
> User-Agent, and deployed Wazuh to validate a custom rule mapped to
> MITRE ATT&CK T1110: a simulated SSH brute force raised a level 10
> alert in about 1 second.

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/natannn14/blue-team-soc-lab)

**Try it in 1 click:** open the Codespace above — it runs the demo and
the test suite on creation. Or locally, no dependencies beyond Python 3.10+:

```bash
make demo            # offline replay: sample auth log -> T1110 alert + triage verdict
make demo-scenarios  # same detection, four outcomes: attempt, compromise, typo, known scanner
make test   # 95 unit tests
make wazuh-test   # the rules in a real Wazuh 4.14.11 engine (docker or podman)
```

![Wazuh alert 100002 - SSH brute force, level 10](evidence/phase4-wazuh-alert-100002.png)

**Evidence, 1 click each:** [Phase 4 report](reports/phase4-siem-detection.md) ·
[Wazuh rule 100002](detections/wazuh-ssh-bruteforce.xml) ·
[Sigma rule](detections/sigma-ssh-bruteforce.yml) ·
[IR playbook](playbooks/ir-ssh-bruteforce.md) ·
[Triage casebook](playbooks/triage-casebook.md) ·
[Phase 3 capture report](reports/phase3-network-analysis.md) ·
[Interview walkthrough](docs/interview-walkthrough.md)

**Author:** [Natã Borges](https://github.com/natannn14) · Goiânia, Brazil ·
Computer Engineering, IF Goiano · Targeting SOC / Blue Team roles

## The problem this solves

A brute-force alert nobody sees in time is the same as no alert. Junior SOC work is mostly this: tell a real attack from noise, write down what happened, and escalate with context instead of forwarding a raw alert. This lab is where I practice that loop end to end, on my own machines, with evidence a recruiter can open in one click.

## What I deliberately did NOT build

- No public live service. The live demo ran on my home server and is recorded in screenshots; what anyone can run is the offline replay. Detection evidence is sanitized before it is committed.
- No raw logs, credentials or agent keys in the repo. If it cannot be shown safely, it does not ship.
- No claim of SOC employment. This is a lab that simulates Tier 1 work; my day job is B2B network and cloud security support.

## Decisions that matter

- Detection is proven, not asserted: the custom Wazuh rule 100002 fired at level 10 about 1 second after the 5th failed SSH login, and the offline demo replays the same detection so anyone can test it without my infrastructure.
- Every alert gets a written triage: hypothesis, evidence, decision. Registering what was discarded is part of the job, not paperwork after it.
- Limitations are declared in the report (attack originated from the target machine itself), because an honest lab beats a polished story in an interview.

## Security from the base

- Least-privilege CI, sanitized evidence, and a simulation script that uses a deliberately wrong lab password with cleanup, never a real credential.
- The root-login and `MaxAuthTries` checks carry a CIS Benchmark recommendation number, with the benchmark and version named.

## Iterations from use

| Feedback / finding | What changed | Why |
|---|---|---|
| Simulation with BatchMode never attempted a password, so the rule could never fire | Rewrote it with an askpass helper and a wrong lab password | A detection that cannot be triggered proves nothing |
| Recruiter could not test the lab quickly | Added Codespaces button, `make demo` offline replay and one-click evidence links | Proof in minutes, not promises |

## Current state

Live Wazuh detection validated and documented; test suite and CI green on main. Gap found on the server (MITRE T1078, `wazuh-logtest`, 2026-12-31): a login that succeeds after the `100002` alert raised no compromise alert ([output](evidence/phase6-wazuh-logtest-40112.txt)). **Fixed in the repo and in the CI engine, not yet deployed on the server:** installing the rule file as `0279-ssh-bruteforce.xml` lets Wazuh's stock rule `40112` alert on that login ([steps](docs/deploy-100002-load-order.md)). It also alerts on a real user who mistypes five times and then logs in. Stock `5763` still does not fire with `100002` installed. Measurements, costs and what is still not detected are in [`detections/README.md`](detections/README.md#the-gap-after-100002-and-the-fix).

## Skills Demonstrated

| Skill | Evidence in this repo |
| :--- | :--- |
| Linux hardening | `scripts/audit_hardening.py`, `evidence/01-python-hardening-audit.png` |
| Python automation and testing | `tests/` (95 unit tests) |
| Vulnerability management (CVE/CVSS) | `reports/cve-assessment.md` (simulated exercise), `scripts/triage_cves.py` over Trivy JSON |
| Incident response (NIST SP 800-61: Rev. 2 phases, mapped to Rev. 3) | `playbooks/ir-ssh-bruteforce.md` |
| Alert triage and escalation | Decision guide in the playbook, `playbooks/triage-casebook.md`, verdicts in `scripts/demo.py` |
| Detection engineering (MITRE ATT&CK) | `detections/` — rule, test case, false-positive tuning |
| Log analysis | `evidence/sample-auth.log`, timeline in the playbook |
| Network analysis (tcpdump) | Live Fedora capture 2026-12-12: `reports/phase3-network-analysis.md`, `evidence/phase3-capture-summary.txt` |
| SIEM deployment (Wazuh) | Live 2026-12-15: `reports/phase4-siem-detection.md`, `evidence/phase4-wazuh-alert-100002.png`, `docs/phase4-wazuh-runbook.md`, `detections/` |
| Technical communication | This README, `docs/interview-walkthrough.md` |

## Case Studies

### 1. Linux Hardening Audit
- **Problem:** SSH and file-permission misconfigurations are a common
  entry point, and manual checks do not scale or repeat reliably.
- **What I built:** Python script (stdlib only) checking
  `PermitRootLogin`, `PasswordAuthentication` and `MaxAuthTries`
  in `sshd_config`, `/etc/passwd` and `/etc/shadow`
  permissions, and UFW or firewalld status. PASS/WARN output, summary, JSON mode,
  exit code for automation, and unit tests.
- **CIS references:** root login is [5.2.10](https://tenable.com/audits/items/CIS_Debian_Linux_8_Server_v2.0.2_L1.audit:96a6fedc80344229181b5d2774029e93) and `MaxAuthTries` is
  [5.2.7](https://tenable.com/audits/items/CIS_Debian_Linux_8_Server_v2.0.2_L1.audit:e284af3f8f1ae531ba6a118270068440) in the CIS Debian Linux 8
  Benchmark v2.0.2. Debian 8 is end of life, the numbers differ in other
  benchmarks and versions, and the script was not checked against a current one.
  `PasswordAuthentication` has no number here. The 5.2.12 it used to carry is a
  different setting, `PermitUserEnvironment`, in the
  [CIS Distribution Independent Linux Benchmark v2.0.0](https://tenable.com/audits/items/CIS_Distribution_Independent_Linux_Server_L1_v2.0.0.audit:88803b60d7fa72f1f9fb1114c6f931b6).
- **Judgment call:** `PermitRootLogin prohibit-password` counts as a
  pass, because key-only root login is secure; the CIS item asks for `no`. `Match` blocks are not
  treated as global defaults.
- **Scope:** six checks. It is a teaching tool, not a replacement for a
  full benchmark scanner such as Lynis, OpenSCAP or CIS-CAT.
- **Evidence:** screenshot below, tests in `tests/`. The screenshot is an old run
  (2026-12-01, WSL without `sshd_config`): it shows no SSH checks and predates the
  current labels.

![Linux hardening audit evidence](evidence/01-python-hardening-audit.png)

### 2. Vulnerability Triage — Beyond CVSS
- **Problem:** patching by CVSS score alone wastes the window on the
  wrong finding first.
- **Finding:** CVE-2024-5535 (CVSS 9.1, public PoC, internet-facing)
  prioritized **P1 immediate**; CVE-2023-5363 (CVSS 7.5, internal,
  no active exploit) as **P2** for the maintenance window.
- **Method:** explicit rules in the report, implemented in
  `scripts/triage_cves.py` (reads Trivy JSON, records the image digest,
  and lets context raise a priority but never lower it).
- **Status:** the two CVEs and their context are a **simulated exercise**.
  The real scan of the lab image, the fix and the rescan are the open item.
- **Evidence:** `reports/cve-assessment.md`, with reproduce commands.

### 3. SSH Brute-Force Detection & Response — T1110
- **Problem:** credential guessing against SSH is constant background
  noise until one password works.
- **Detection:** 5 failed logins from one IP in 5 minutes, deployed as
  custom Wazuh rule `100002` (source in `detections/`). Tested with
  `wazuh-logtest` and a live simulated attack, with false positives
  (NAT, forgotten passwords) documented.
- **Response:** playbook with the NIST SP 800-61 Rev. 2 phases, covering triage (did any login
  succeed?), containment, eradication, recovery, and lessons learned.
- **Triage:** the alert is only the start. `scripts/demo.py` returns a
  different verdict for the same detection depending on what happened
  next: *attempt* (block), *possible compromise* (a login succeeded from the
  same IP, escalate), *no alert* (a typo) or *known source* (confirm with the
  owner). `playbooks/triage-casebook.md` works five fictional cases
  through the same seven questions.
- **Evidence:** `playbooks/ir-ssh-bruteforce.md`,
  `reports/phase4-siem-detection.md`,
  `evidence/phase4-wazuh-alert-100002.png`.

## Framework Mapping

| Item | Framework | Reference |
| :--- | :--- | :--- |
| SSH brute-force | MITRE ATT&CK | TA0006 Credential Access / T1110 Brute Force |
| Incident response | [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (CSF 2.0 profile) | Playbook phases are from Rev. 2 (superseded April 2025), [mapped to CSF 2.0 Functions](playbooks/ir-ssh-bruteforce.md#nist-mapping) |
| Linux baseline | CIS Debian Linux 8 Benchmark v2.0.2 | 5.2.7, 5.2.10 |
| Vulnerability priority | CVE / CVSS v3 + context | Exposure and exploit availability over score alone |

## Architecture

```mermaid
flowchart LR
    A[ThinkPad T14<br/>Linux endpoint + Wazuh Agent] -->|journald, port 1514| B[PC - Wazuh SIEM<br/>Manager + Indexer + Dashboard<br/>Phase 4 - validated]
    C[Python Hardening Audit] --> A
    D[Trivy Scanner] --> E[CVE Triage Report]
    B --> F[Alert: T1110<br/>5 failures / 5 min]
    F --> G[IR Playbook]
```

## How to Run

**Prerequisites:** Python 3.10+. No external dependencies.
Ubuntu Server 24.04 LTS, Fedora or WSL, with `ufw` or `firewalld` for the firewall check.

```bash
python3 scripts/audit_hardening.py          # human-readable report
python3 scripts/audit_hardening.py --json   # JSON for automation
make test                                   # 95 unit tests
```

Exit code is `0` when every check passes and `1` when any check warns.

**Example output:**

```text
=== Linux Hardening Audit Report | 2026-12-01 03:00:00 UTC ===
[PASS] PermitRootLogin disabled (CIS Debian 8 v2.0.2: 5.2.10) (current=no)
[PASS] PasswordAuthentication disabled (current=no)
[PASS] MaxAuthTries <= 4 (CIS Debian 8 v2.0.2: 5.2.7) (current=3)
[PASS] Permissions on /etc/passwd (<= 0o644) (current=0o644)
[PASS] Permissions on /etc/shadow (<= 0o640) (current=0o640)
[PASS] Host Firewall (UFW) enabled (Status: active)
Summary: 6 PASS / 0 WARN out of 6 checks
```

## Roadmap

- [x] **Phase 1 — Linux Hardening & Python Automation**
- [x] **Phase 2 — Vulnerability Management (CVE/CVSS) & IR Playbook (NIST SP 800-61 Rev. 2 phases)**
- [x] **Phase 3 — Network Packet Capture (`tcpdump`, DNS/HTTP inspection)**
  Completed 2026-12-12 on the Fedora ThinkPad: 80 packets, 31 DNS
  queries, 2 expected findings (long DNS name, curl User-Agent).
  Sanitized evidence in `reports/phase3-network-analysis.md`.
- [x] **Phase 4 — Wazuh SIEM Deployment & Brute-Force Detection (T1110)**
  Completed 2026-12-15: Wazuh 4.14.11 single-node (Docker) on my
  Windows PC, agent on the Fedora ThinkPad. Custom rule `100002`
  raised a level 10 alert about 1 s after the 5th counted failed
  SSH login, with no successful login. Evidence in
  `reports/phase4-siem-detection.md` and
  `evidence/phase4-wazuh-alert-100002.png`.
- [x] **Phase 5 — Live demo: detect and block**
  Completed 2026-12-16: Wazuh and a disposable SSH target on a home
  server, Active Response drops the attacker's IP after rule `100002`
  fires. The run is recorded in `evidence/phase5-live-dashboard.png`; how it
  is built is in [`lab/`](lab/).
- [x] **Phase 6 — Triage maturity**
  Completed 2026-12-17: verdicts for attempt vs compromise, decision
  guide, casebook, context-based CVE prioritization, and tests that keep
  the docs and the code in step.
- [ ] **Open:** real Trivy scan and rescan of the lab image
  (`reports/cve-assessment.md`, section 5); applying the load-order fix for a login after a
  brute force that `100002` caught on the server (`docs/deploy-100002-load-order.md`).

## Repository Structure

```text
blue-team-soc-lab/
├── README.md
├── LICENSE
├── Makefile
├── .devcontainer/devcontainer.json
├── scripts/
│   ├── audit_hardening.py
│   ├── analyze_capture.py
│   ├── demo.py
│   ├── triage_cves.py
│   ├── wazuh_engine_check.py               # rules in a real analysisd (CI)
│   └── simulate_ssh_failures.sh
├── tests/
├── detections/
│   ├── README.md
│   ├── sigma-ssh-bruteforce.yml
│   ├── wazuh-ssh-bruteforce.xml
│   └── wazuh-ssh-bruteforce-then-success.xml   # exercise, not deployed
├── lab/                                        # live demo (Phase 5)
├── playbooks/
│   ├── ir-ssh-bruteforce.md
│   └── triage-casebook.md
├── reports/
│   ├── cve-assessment.md
│   ├── phase3-network-analysis.md
│   └── phase4-siem-detection.md
├── docs/
│   ├── interview-walkthrough.md
│   ├── phase3-tcpdump-runbook.md
│   └── phase4-wazuh-runbook.md
└── evidence/
    ├── 01-python-hardening-audit.png
    ├── phase3-capture-summary.txt
    ├── phase4-wazuh-alert-100002.png
    ├── sample-auth.log
    ├── scenario-*.log               # compromise, typo, known scanner
    └── sample-tcpdump.txt
```

## How AI was used

The code, tests and most of the documentation I have added here since 2026-12-13
were written with AI assistants (Claude Code and others), under my direction.
AI co-authors are marked in the commit trailers, though not on every commit. I
installed and ran the Wazuh lab, ran the attack simulation and the server
`wazuh-logtest` cases on my own machines, made the decisions, and merged every
pull request. The root-cause analysis of the `100002` gap and the CI engine check
were done with AI.

## Ethics & Scope

All activity is in my own lab. Sample logs use TEST-NET documentation
addresses (RFC 5737). No third-party systems were tested.

## Limitations

- **The CVE assessment is a simulated exercise.** Its two findings and their context are scenario assumptions; no scanner output is attached yet.
- **The hardening audit is six checks**, not a full CIS benchmark.
- **Phase 4** was validated with an attack from the same host that was the target, and the SIEM host had no fixed IP. In the live demo the attacker was a container on an isolated Docker network, not an internet source.
- **Detection rules are lab-tested, not production-tuned.** Wazuh ships similar stock rules (`5763`, `5712`, `40112`); the custom ones mostly change thresholds and windows. The fix for a success after `100002` (stock `40112`, by load order) is not yet deployed on the server, and a login before the fifth failure or from another address raises no compromise alert. `100005` is an exercise, not deployed or validated.
- **The offline replay reads only traditional syslog timestamps** (`Dec  1 03:12:45`). A log with ISO 8601 timestamps gives no alert.
- **`sshd-session`** (the name newer OpenSSH logs under) is read by the replay and was decoded by the CI engine for one case; no such line from a live host was tested.
- **The triage cases are fictional** and use invented numbers; they show reasoning, not operational experience.
- The live demo is not a public service. The offline replay is not a live Wazuh manager.
