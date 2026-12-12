# Phase 4 — SIEM Detection Report (template)

> Fill this in after the live Wazuh deployment. Do not mark Phase 4
> complete in the README until the dashboard evidence exists.

**Date (UTC):** YYYY-MM-DD
**Stack:** Wazuh single-node (Docker), version ___
**Agent host:** Ubuntu 24.04 lab VM
**Rule:** 5 failed SSH logins / same IP / 5 minutes, T1110, level 10

## Timeline (UTC)
| Time | Event |
| :--- | :--- |
| HH:MM:SS | Simulation started |
| HH:MM:SS | 5th failed login, threshold crossed |
| HH:MM:SS | Wazuh alert visible in dashboard |
| HH:MM:SS | Triage: no successful login found |
| HH:MM:SS | Containment decision: ___ |

## Evidence
- Dashboard screenshot: `evidence/02-wazuh-ssh-bruteforce.png` (sanitized)
- Sample log: `evidence/sample-auth.log`

## False positives & tuning
NAT, scanners, stale keys, allowlist decisions and why.

## Conclusion
Detection latency, what worked, what broke, and the next rule I
would write.
