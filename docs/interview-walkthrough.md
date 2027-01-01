# Interview Walkthrough (3 minutes)

How I explain this project in an interview, in plain language first,
technical detail second. The README and `docs/portfolio.md` are the source of
truth for what is done; this file is checked against it by `tests/test_docs.py`.

## 1. What it is (30 seconds)
A Blue Team lab that simulates Tier 1 SOC work: hardening a Linux
server, triaging vulnerabilities, detecting an SSH brute force in a real
SIEM, and deciding what to do with the alert. I ran a live demo on my
home server: a button started a real brute force against a disposable
container, Wazuh detected it and Active Response blocked the attacker. It
is recorded in `evidence/phase5-live-dashboard.png` and is not a public
service; what anyone can run is the offline replay (`make demo`).

## 2. What I built (90 seconds)
- A Python audit script that checks three SSH settings (two carry a CIS
  Benchmark number: Debian 8 v2.0.2, 5.2.10 and 5.2.7), sensitive file permissions, and firewall
  status. It prints PASS/WARN, a summary, JSON for automation, and an
  exit code, and it has unit tests. It is six checks, not a full benchmark.
- Wazuh 4.14.11 with a custom rule: 5 failed SSH logins from one IP in
  5 minutes (MITRE T1110, level 10). Validated with `wazuh-logtest` and
  a real brute force; the alert came in about a second.
- A triage step after the alert. The same detection can end four ways:
  an attempt (block it), a possible compromise (a login succeeded from
  the same IP: escalate now), a typo (no alert) or a known scanner
  (confirm with the owner). `scripts/demo.py` runs that decision on four
  sample logs, and `playbooks/triage-casebook.md` works five fictional
  cases through the same seven questions.
- A vulnerability method: priority = CVSS plus exposure, exploit
  evidence and asset criticality, implemented in `scripts/triage_cves.py`
  over Trivy output. The CVE report itself is a **simulated exercise**;
  the real scan and rescan are still open and listed as such.
- An incident response playbook for SSH brute force using the phases of NIST
  SP 800-61 Rev. 2 (superseded in April 2025; the playbook maps them to the
  CSF 2.0 Functions as Rev. 3 does), with a decision guide for false positive vs true positive,
  attempt vs compromise, and when to escalate.

## 3. What I learned (30 seconds)
Hardening is not a checklist you run once; it is a baseline you verify
continuously. Detection without tuning creates noise: NAT, scanners and
stale keys are false positives you have to plan for. And an alert is the
start of the work: "blocked the IP" is not an answer if a login already
succeeded.

## 4. What is still open (30 seconds)
- The CVE assessment needs a real Trivy scan of the lab image and a
  rescan after the fix, pinned by digest.
- "Login succeeded after a brute force" was a gap that my own rule caused in
  part. With `wazuh-logtest` on my server, the stock `40112` fired after Wazuh's
  own `5712`, but not after my custom `100002`. By the source, rule files load by
  name and `40112` only remembers rules loaded before it. Installing my file as
  `0279-ssh-bruteforce.xml` fixes that in the repo and on the CI engine; it is not
  yet deployed on the server. The alert is Wazuh's rule, not mine. The price: my
  own five typos followed by the right password alert too. And stock `5763` still
  does not fire for an existing user, because my rule keeps it from counting to 8
  (`detections/README.md`, cases `M5` and `M6`).
- The detection is lab-tested, not tuned on production traffic.

## 5. Questions I should be ready for
- *What was the hardest problem?* Pick a real one from the Phase 4 report:
  the rule depended on `5716` but a failed password is logged as `5760`.
- *Which parts did you write, and which had help from tutorials,
  documentation or AI?* Answer plainly: what I added since 2026-12-13 (code,
  tests, most docs) was written with AI assistants under my direction; I ran the
  lab and the server tests, decided and merged (README, "How AI was used"). The
  `100002` root cause and the CI engine check were done with AI. Then show you
  can change a rule: raise the threshold for ordinary users, lower it for `root`, and
  say what each change costs in false positives (see
  `detections/README.md`, "Tuning exercise").
- *How do you tell a false positive from a real alert?* Section 2.1 of the playbook.
