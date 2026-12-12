# Interview Walkthrough (3 minutes)

How I explain this project in an interview, in plain language first,
technical detail second.

## 1. What it is (30 seconds)
A Blue Team lab that simulates Tier 1 SOC work: hardening a Linux
server, triaging vulnerabilities, and documenting how I would detect
and respond to an SSH brute-force attack.

## 2. What I built (90 seconds)
- A Python audit script that checks SSH settings against CIS Controls
  5.2.7, 5.2.10 and 5.2.12, sensitive file permissions, and firewall
  status. It prints PASS/WARN, a summary, JSON for automation, and an
  exit code, and it has unit tests.
- A vulnerability report where I prioritized CVE-2024-5535 as P1 over
  a 7.5 CVSS finding, because it had a public PoC and internet
  exposure. CVSS alone does not decide priority; context does.
- An incident response playbook for SSH brute-force (MITRE T1110)
  following NIST SP 800-61, plus a proposed Wazuh detection rule:
  5 failed logins from one IP in 5 minutes.

## 3. What I learned (30 seconds)
Hardening is not a checklist you run once; it is a baseline you verify
continuously. And detection without tuning creates noise: NAT, scanners
and stale keys are false positives you have to plan for.

## 4. What is next (30 seconds)
Phase 3: capture and inspect traffic with tcpdump (DNS and HTTP).
Phase 4: deploy Wazuh, simulate the brute-force, and capture the SIEM
alert as evidence. Both are marked as planned in the README until
they are actually done.
