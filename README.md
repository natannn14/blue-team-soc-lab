# SSH log triage: did someone try to break in, and did they get in?

![CI](https://github.com/natannn14/blue-team-soc-lab/actions/workflows/ci.yml/badge.svg)

Give it an SSH log and get a plain-language report (in Portuguese): what was tried, whether a login followed, and what to do now.

**[See four example reports in your browser](https://natannn14.github.io/blue-team-soc-lab/)** (invented data, nothing to install).

*Em português: você entrega um log de SSH e recebe um relatório dizendo se alguém tentou entrar, se conseguiu e o que fazer. Veja os [exemplos](https://natannn14.github.io/blue-team-soc-lab/) e [`docs/produto.md`](docs/produto.md).*

![Report generated from the invented compromise example: possible compromise, and what to do now](evidence/report-compromise-example.png)

Needs Git and Python 3.10+, nothing else. On Windows use `py` instead of `python3`.

```bash
git clone https://github.com/natannn14/blue-team-soc-lab.git
cd blue-team-soc-lab
python3 scripts/report.py
```

That reads an **invented** example log, writes `report.html` and prints the verdict. Open the file in a browser. With your own log:

```bash
sudo journalctl -t sshd -t sshd-session -o short-iso > ssh.log    # or a copy of auth.log / secure
python3 scripts/report.py ssh.log --known 198.51.100.20           # --known: sources you already confirmed
```

Logs hold IP addresses and user names: analyse them on your own machine, and only with permission from the server's owner. The [web page](https://natannn14.github.io/blue-team-soc-lab/) only shows examples; it does not receive files.

## Who it is for

- Someone who looks after a few Linux servers without a SOC, and wants to know whether the noise in the log ever got in.
- A junior analyst learning triage: the same detection ends as *possible compromise*, *attempt*, *nothing above the threshold* or *could not evaluate*.

It is **not** a SIEM, it is not real-time and it blocks nothing. Wazuh and fail2ban already detect and block; what this adds is the explained triage.

## Real detection in Wazuh

On 2026-12-16, on my home server, Wazuh detected an SSH brute force on the 5th
failed login and Active Response blocked the attacker. The screenshot records
that run. The live dashboard is not up as a public service.

[![Live dashboard after a real run: 10 attempts, 5 reached SSH, 5 dropped at the firewall](evidence/phase5-live-dashboard.png)](evidence/phase5-live-dashboard.png)

How it is built: [`lab/`](lab/)

![Wazuh alert 100002 - SSH brute force, level 10](evidence/phase4-wazuh-alert-100002.png)

**Known gap:** a login that succeeds after the `100002` alert raised no compromise alert on the server (`wazuh-logtest`, 2026-12-31, [output](evidence/phase6-wazuh-logtest-40112.txt)). **Fixed in the repo and in the CI engine, not yet deployed on the server:** installing the rule file as `0279-ssh-bruteforce.xml` lets Wazuh's stock rule `40112` alert on that login ([steps](docs/deploy-100002-load-order.md)). It also alerts on a real user who mistypes five times and then logs in. Stock `5763` still does not fire with `100002` installed. Measurements, costs and what is still not detected are in [`detections/README.md`](detections/README.md#the-gap-after-100002-and-the-fix).

**Evidence:** [Phase 4 report](reports/phase4-siem-detection.md) ·
[Wazuh rule 100002](detections/wazuh-ssh-bruteforce.xml) ·
[Sigma rule](detections/sigma-ssh-bruteforce.yml) ·
[IR playbook](playbooks/ir-ssh-bruteforce.md) ·
[Triage casebook](playbooks/triage-casebook.md) ·
[Phase 3 capture report](reports/phase3-network-analysis.md) ·
[Interview walkthrough](docs/interview-walkthrough.md) ·
[Case studies, frameworks and roadmap](docs/portfolio.md)

## Architecture

```mermaid
flowchart LR
    A[ThinkPad T14<br/>Linux endpoint + Wazuh Agent] -->|journald, port 1514| B[PC - Wazuh SIEM<br/>Manager + Indexer + Dashboard<br/>Phase 4 - validated]
    C[Python Hardening Audit] --> A
    D[Trivy Scanner] --> E[CVE Triage Report]
    H[SSH log file] --> I[scripts/demo.py<br/>parse + triage]
    I --> J[scripts/report.py<br/>HTML report]
    B --> F[Alert: T1110<br/>5 failures / 5 min]
    F --> G[IR Playbook]
```

## Other commands

```bash
make report LOG=ssh.log   # same as scripts/report.py
make demo                 # terminal replay: sample log -> T1110 alert + triage verdict
make demo-scenarios       # same detection, four outcomes
make test                 # 147 unit tests
make wazuh-test           # the rules in a real Wazuh 4.14.11 engine (docker or podman)
```

The demo and tests also run in [GitHub Codespaces](https://codespaces.new/natannn14/blue-team-soc-lab).

## Skills Demonstrated

| Skill | Evidence in this repo |
| :--- | :--- |
| Linux hardening | `scripts/audit_hardening.py`, `evidence/01-python-hardening-audit.png` |
| Python automation and testing | `tests/` (147 unit tests) |
| Vulnerability management (CVE/CVSS) | `reports/cve-assessment.md` (simulated exercise), `scripts/triage_cves.py` over Trivy JSON |
| Incident response (NIST SP 800-61: Rev. 2 phases, mapped to Rev. 3) | `playbooks/ir-ssh-bruteforce.md` |
| Alert triage and escalation | Decision guide in the playbook, `playbooks/triage-casebook.md`, verdicts in `scripts/demo.py`, explained by `scripts/report.py` |
| Detection engineering (MITRE ATT&CK) | `detections/` — rule, test case, false-positive tuning |
| Log analysis | `evidence/sample-auth.log`, timeline in the playbook |
| Network analysis (tcpdump) | Live Fedora capture 2026-12-12: `reports/phase3-network-analysis.md`, `evidence/phase3-capture-summary.txt` |
| SIEM deployment (Wazuh) | Live 2026-12-15: `reports/phase4-siem-detection.md`, `evidence/phase4-wazuh-alert-100002.png`, `docs/phase4-wazuh-runbook.md`, `detections/` |
| Technical communication | This README, `docs/interview-walkthrough.md` |

## Limitations

- **The report counts only `Failed password` lines**: 5 from one IP in 5 minutes. Slow or distributed attacks stay below it, and `Invalid user`, public-key failures and other `sshd` lines are counted as seen, not evaluated. On a key-only server that is most of an attack: the report warns about it but names no source.
- **A login is linked to failures only from the same IP.** A stolen password used from elsewhere is not reported as a compromise.
- **Log formats:** traditional syslog and ISO 8601 timestamps, including `message repeated N times`. Traditional syslog has no year or time zone, so they are inferred (New Year is detected by the month jump). `journalctl` JSON, non-English month names and Windows OpenSSH events are not read.
- **Not tested on a production server's log.** It was tested on invented lines and on logs written by real OpenSSH in throwaway Ubuntu 24.04 and Debian 13 containers (the Debian one, with `sshd-session`, is a [test fixture](tests/fixtures/debian13-real-sshd.txt)). Alpine's log format is not read: the result is *could not evaluate*. `sshd-auth` lines are counted, not evaluated.
- **The CVE assessment is a simulated exercise.** Its two findings and their context are scenario assumptions; no scanner output is attached yet.
- **The hardening audit is six checks**, not a full CIS benchmark.
- **Phase 4** was validated with an attack from the same host that was the target, and the SIEM host had no fixed IP. In the live demo the attacker was a container on an isolated Docker network, not an internet source.
- **Detection rules are lab-tested, not production-tuned.** Wazuh ships similar stock rules (`5763`, `5712`, `40112`); the custom ones mostly change thresholds and windows. The fix for a success after `100002` (stock `40112`, by load order) is not yet deployed on the server, and a login before the fifth failure or from another address raises no compromise alert. `100005` is an exercise, not deployed or validated.
- **The triage cases are fictional** and use invented numbers; they show reasoning, not operational experience.
- The live demo is not a public service. The offline replay is not a live Wazuh manager.

## About

[Natã Borges](https://github.com/natannn14) · Goiânia, Brazil · Computer Engineering student at IF Goiano, looking for a SOC / Blue Team internship or junior role. This is a study project, not SOC employment.

## How AI was used

The code, tests and most of the documentation I have added here since 2026-12-13
were written with AI assistants (Claude Code and others), under my direction.
AI co-authors are marked in the commit trailers, though not on every commit. I
installed and ran the Wazuh lab, ran the attack simulation and the server
`wazuh-logtest` cases on my own machines, made the decisions, and merged every
pull request. The root-cause analysis of the `100002` gap and the CI engine check
were done with AI. The log report (`scripts/report.py`), the static page and their documentation were also written with AI.

## Ethics & Scope

All activity is in my own lab. Sample logs use TEST-NET documentation
addresses (RFC 5737). No third-party systems were tested.
