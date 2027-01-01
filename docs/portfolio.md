# Portfolio notes: case studies, frameworks, roadmap

The long version of the [README](../README.md).

## In 30 seconds

I built a tested Python Linux hardening audit,
practiced CVE prioritization by exposure and exploit availability (not just
CVSS), wrote an IR playbook on NIST incident response phases, captured live DNS/HTTP
traffic on my Fedora ThinkPad, flagging a long DNS name and a curl
User-Agent, and deployed Wazuh to validate a custom rule mapped to
MITRE ATT&CK T1110: a simulated SSH brute force raised a level 10
alert in about 1 second.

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

![Linux hardening audit evidence](../evidence/01-python-hardening-audit.png)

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

### Running the audit

Ubuntu Server 24.04 LTS, Fedora or WSL, with `ufw` or `firewalld` for the firewall check.

```bash
python3 scripts/audit_hardening.py          # human-readable report
python3 scripts/audit_hardening.py --json   # JSON for automation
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

## Why a lab like this

A brute-force alert nobody sees in time is the same as no alert. Junior SOC work is mostly this: tell a real attack from noise, write down what happened, and escalate with context instead of forwarding a raw alert. This lab is where I practice that loop end to end, on my own machines, with evidence a recruiter can open in one click.

## Decisions that matter

- Detection is proven, not asserted: the custom Wazuh rule 100002 fired at level 10 about 1 second after the 5th failed SSH login, and the offline demo replays the same detection so anyone can test it without my infrastructure.
- Every alert gets a written triage: hypothesis, evidence, decision. Registering what was discarded is part of the job, not paperwork after it.
- Limitations are declared in the report (attack originated from the target machine itself), because an honest lab beats a polished story in an interview.

## Security from the base

- Least-privilege CI, sanitized evidence, and a simulation script that uses a deliberately wrong lab password with cleanup, never a real credential.
- The root-login and `MaxAuthTries` checks carry a CIS Benchmark recommendation number, with the benchmark and version named.

## What I deliberately did NOT build

- No public live service. The live demo ran on my home server and is recorded in screenshots; what anyone can run is the offline replay. Detection evidence is sanitized before it is committed.
- No raw logs, credentials or agent keys in the repo. If it cannot be shown safely, it does not ship.
- No claim of SOC employment. This is a lab that simulates Tier 1 work; my day job is B2B network and cloud security support.

## Iterations from use

| Feedback / finding | What changed | Why |
|---|---|---|
| Simulation with BatchMode never attempted a password, so the rule could never fire | Rewrote it with an askpass helper and a wrong lab password | A detection that cannot be triggered proves nothing |
| Recruiter could not test the lab quickly | Added Codespaces button, `make demo` offline replay and one-click evidence links | Proof in minutes, not promises |

## Current state

Live Wazuh detection validated and documented; test suite and CI green on main. Gap found on the server (MITRE T1078, `wazuh-logtest`, 2026-12-31): a login that succeeds after the `100002` alert raised no compromise alert ([output](../evidence/phase6-wazuh-logtest-40112.txt)). **Fixed in the repo and in the CI engine, not yet deployed on the server:** installing the rule file as `0279-ssh-bruteforce.xml` lets Wazuh's stock rule `40112` alert on that login ([steps](../docs/deploy-100002-load-order.md)). It also alerts on a real user who mistypes five times and then logs in. Stock `5763` still does not fire with `100002` installed. Measurements, costs and what is still not detected are in [`detections/README.md`](../detections/README.md#the-gap-after-100002-and-the-fix).

## Framework Mapping

| Item | Framework | Reference |
| :--- | :--- | :--- |
| SSH brute-force | MITRE ATT&CK | TA0006 Credential Access / T1110 Brute Force |
| Incident response | [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (CSF 2.0 profile) | Playbook phases are from Rev. 2 (superseded April 2025), [mapped to CSF 2.0 Functions](../playbooks/ir-ssh-bruteforce.md#nist-mapping) |
| Linux baseline | CIS Debian Linux 8 Benchmark v2.0.2 | 5.2.7, 5.2.10 |
| Vulnerability priority | CVE / CVSS v3 + context | Exposure and exploit availability over score alone |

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
  is built is in [`lab/`](../lab/).
- [x] **Phase 6 — Triage maturity**
  Completed 2026-12-17: verdicts for attempt vs compromise, decision
  guide, casebook, context-based CVE prioritization, and tests that keep
  the docs and the code in step.
- [ ] **Open:** real Trivy scan and rescan of the lab image
  (`reports/cve-assessment.md`, section 5); applying the load-order fix for a login after a
  brute force that `100002` caught on the server (`docs/deploy-100002-load-order.md`).
