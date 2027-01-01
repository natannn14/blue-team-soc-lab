# Phase 4 — SIEM Detection Report

**Date (UTC):** 2026-12-16 (21:32-21:37 on 2026-12-15 in America/Sao_Paulo)
**Stack:** Wazuh single-node (Docker), version 4.14.11
**Agent host:** ThinkPad T14 - Fedora 45
**Rule:** 5 failed SSH logins / same IP / 5 minutes, T1110, level 10

## Timeline (UTC)
| Time | Event |
| :--- | :--- |
| 00:32:37 | Single manual test attempt (1st failed login, `labuser`), before the simulation |
| 00:36:16 | Simulation started (script attempt 1 of 6) |
| 00:36:32 | 5th failed login counted (script attempt 4, plus the manual test), threshold crossed |
| 00:36:32 | Wazuh alert `100002` (level 10) generated. The dashboard shows 00:36:31.9; the two times come from different clocks (PC and ThinkPad) that could differ by up to 1 s, so the alert latency is about 1 s |
| 00:36:41 | Last failed login (script attempt 6) |
| ~00:38 | Triage: reviewed the alert. Failures came from one IP at a regular interval of about 4-5 s, which points to automation. No successful login found (no `Accepted` in the sshd journal, no rule `5715` alert) |
| ~00:38 | Containment decision: block the source IP first, then limit login attempts and close SSH when it is not in use (details below) |

## Evidence
- Dashboard screenshot: `evidence/phase4-wazuh-alert-100002.png` (sanitized)
- Sample log: `evidence/sample-auth.log`

## Containment
1. **Block the source IP first.** It is an immediate action and it
   stops the same source from trying again.
2. **Limit login attempts** to a maximum number per 5-minute window,
   adapted to this environment.
3. **Close SSH when it is not in use** and limit the number of
   connections to what the environment actually needs.

## False positives & tuning
- **A legitimate user who forgot the password** and failed several
  times in a row. The rule counts failures, so it cannot tell a typo
  from guessing.
- **Several home machines behind the same public IP (NAT).** Less
  likely, but possible: their failures add up under one source IP.

To reduce false positives I would restrict the SSH port to the
networks that need it, keep an allowlist of trusted IPs that are not
blocked automatically, and block only sources that cross the
threshold.

## Conclusion
The alert was generated about 1 second after the 5th failed login. The first simulation run produced nothing because the
script was not executable, so it never attempted a login. This was
fixed, and the test then ran. Two more problems were found and fixed
during the test: the rule depended on rule `5716`, but a "Failed
password" event is logged as `5760`, and the script did not try a
password at all.

Limitation: the attack came from the same ThinkPad that was the
target, and the 5-failure count included one manual test attempt.

**Next rule I would write:** a successful login after a brute-force
alert. Rule `100002` tells me someone is guessing passwords, but the
dangerous case is when the guessing works. The new rule would fire
when sshd reports a success (rule `5715`, T1078 Valid Accounts) from
the same source IP shortly after `100002` triggered, within a short
window. It would have a higher level than `100002`, because it means
a likely compromise and should lead straight to containment and
credential reset. This rule is not written or tested yet.

**Update, 2026-12-31:** Wazuh has a stock rule for this idea, `40112` (level 12,
success within 240 s of an `authentication_failures` alert from the same IP). A custom
version was written as `100005` and not deployed. With `wazuh-logtest` on the direct
install on `srv-npc`, not on the Docker stack of this report, `40112` fired after the
stock `5712` but not on a success after `100002`
(`evidence/phase6-wazuh-logtest-40112.txt`). A success after only `100002` therefore
raises no compromise alert. In a later run, eight failures for an existing user did
not fire the stock `5763` with `100002` installed. See `detections/README.md`.

**Later update:** the missing alert is fixed in the repo by the name the rule file is
installed under, and checked on the CI engine; it is not yet deployed on the server
(`docs/deploy-100002-load-order.md`).
