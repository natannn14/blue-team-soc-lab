# Incident Response Playbook — SSH Brute-Force Attempt (`T1110`)

**Framework Reference:** NIST SP 800-61 (phases from Rev. 2, mapped to Rev. 3 below) | **MITRE ATT&CK:** TA0006 (Credential Access) / T1110 (Brute Force)

**Severity:** Medium by default; High if a login succeeds, the source is a known malicious IP, or the target is a privileged account.

Worked examples of this playbook, including cases that end in "no incident",
are in [`triage-casebook.md`](triage-casebook.md). The offline replay
(`make demo-scenarios`) runs the decision in section 2.5 on four sample logs.

## NIST mapping

The section names below come from the life cycle of SP 800-61 Rev. 2, which was
superseded in April 2025 by
[SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final). Rev. 3 is a
CSF 2.0 Community Profile, and this playbook was not written against that
profile. The table applies the phase-to-Function mapping of Rev. 3, section 2.1,
Table 1:

| Playbook section (Rev. 2 phase) | CSF 2.0 Functions in Rev. 3 |
| :--- | :--- |
| 1. Preparation | Govern, Identify (all Categories), Protect |
| 2. Detection & Analysis | Detect, Identify (Improvement Category) |
| 3. Containment and 4. Eradication & Recovery | Respond, Recover, Identify (Improvement Category) |
| 5. Lessons Learned (Rev. 2: Post-Incident Activity) | Identify (Improvement Category) |

## 1. Preparation
- Ensure `auditd` and Wazuh agent are active on Linux endpoints, forwarding `/var/log/auth.log` events to the SIEM.
- Enforce baseline SSH hardening (`PermitRootLogin no`, key-based authentication, `MaxAuthTries 3`).
- Keep an inventory of the sources that legitimately fail logins (admin jump hosts, vulnerability scanners, monitoring). Triage is much faster when "is this IP ours?" has an answer.

## 2. Detection & Analysis (Triage)
- **Trigger:** 5 or more failed SSH authentication events from a single source IP within 5 minutes
  (Wazuh rule `100002`, source in [`detections/wazuh-ssh-bruteforce.xml`](../detections/wazuh-ssh-bruteforce.xml);
  validated in [`reports/phase4-siem-detection.md`](../reports/phase4-siem-detection.md)).
- **Example log (illustrative):**
  ```text
  Dec  1 03:12:45 ubuntu sshd[1234]: Failed password for root from 203.0.113.10 port 52341 ssh2
  Dec  1 03:12:47 ubuntu sshd[1234]: Failed password for root from 203.0.113.10 port 52341 ssh2
  Dec  1 03:12:49 ubuntu sshd[1234]: Failed password for admin from 203.0.113.10 port 52342 ssh2
  ```
  `203.0.113.10` is a TEST-NET documentation address, used here only as an example.
- **Evidence Collection:**
  - Extract source IP, target username, port, and timestamps (standardized in **UTC**).
  - Check threat intelligence feeds (AbuseIPDB, VirusTotal) for external source IPs. A reputation hit supports a conclusion; a clean result proves nothing, because new infrastructure has no history.
  - Verify whether any `Accepted password` or `Accepted publickey` event followed the failed attempts.

**Timeline template (UTC):**

| Time (UTC) | Event | Source IP | Target user |
| :--- | :--- | :--- | :--- |
| 03:12:45 | Failed SSH login | 203.0.113.10 | root |
| 03:12:47 | Failed SSH login | 203.0.113.10 | root |

### 2.1 True positive or false positive?

Decide from evidence, not from how the alert looks.

| Question | Points to a false positive | Points to a true positive |
| :--- | :--- | :--- |
| Which usernames? | One real account, repeated | Many different names (`root`, `admin`, `guest`, `ubuntu`) |
| What cadence? | Even intervals, like a scheduled job with a stale key | Fast, irregular bursts from a tool |
| Whose address? | In the asset inventory (admin, scanner, monitor), or a shared NAT | Unknown external address with no business reason to connect |
| When? | Working hours, from the usual location | 03:00, or a country the user never connects from |

An alert becomes a false positive only after the owner of the source confirms it.
Until then it is treated as an attempt. Tune the rule afterwards (see
[`detections/README.md`](../detections/README.md)); never silence it by guessing.

### 2.2 Attempt or actual compromise?

In this order:

1. **Did a login succeed from the same IP, at or after the first failure of the alert window (including during the failures before the threshold)?**
   `grep "Accepted" /var/log/auth.log | grep <ip>`. A success from a different
   address says nothing about this attacker; a success before the alert window
   is an ordinary earlier login (still note it rather than claiming no login occurred).
2. **If yes, what happened after the login?** `last -i`, `who`, `ss -tnp` for
   outbound connections, `ausearch -ua <user>` for commands, then the
   persistence checks in section 4 (`authorized_keys`, `crontab`, `systemd`, new users).
3. **Decide.**
   - Only failures: **attempt**.
   - Success from the same IP, account owner has not confirmed it: **possible compromise**. Treat it as real until the owner answers.
   - Success plus any post-login anomaly (new key, new cron job, unexpected outbound connection): **confirmed compromise**.

### 2.3 Incident or suspicious activity without proven impact?

A failed brute force that was blocked has no impact on confidentiality, integrity
or availability. It is logged in the ticket, the source is blocked, and no incident
is declared. An incident is declared when unauthorized access or malicious code
execution is confirmed, or when it cannot be ruled out (possible compromise).

### 2.4 Escalate now, or can it wait?

| Situation | Severity | Action | Escalate |
| :--- | :--- | :--- | :--- |
| Attempt, no success, unknown external source | Medium | Block source, keep watching for a success from it | No. Ticket for the next review |
| Source confirmed as ours (scanner, admin) | Low | Confirm with the owner, tune the rule, do not block automatically | No |
| Same attempt against several hosts at once | Medium | Block, correlate across assets | Yes, to Tier 2: it is a campaign, even if nothing succeeded |
| Success from the same IP at or after the start of the alert window (including during the failures), or any success on `root` or an admin account | High | Isolate the host, kill the session, rotate credentials | **Immediately**, to Tier 2 or the on-call incident lead |
| Success plus persistence or unexpected outbound traffic | Critical | Contain first, preserve evidence, start the incident | **Immediately**, incident lead and management per policy |

An escalation message always says: what was seen, on which asset, when (UTC),
the evidence, what has already been done, **what is still unknown**, and what is
being asked of the receiver. Do not rate everything Critical: an analyst who
escalates everything is as useless as one who escalates nothing.

### 2.5 The same decision as code

`scripts/demo.py` applies 2.2 to a log, per source IP:

| Log | Outcome | Verdict |
| :--- | :--- | :--- |
| `evidence/sample-auth.log` | 6 failures, no success | `ATTEMPT` (Medium) |
| `evidence/scenario-compromise-auth.log` | 6 failures, then `Accepted` from the same IP | `POSSIBLE COMPROMISE` (High) |
| `evidence/scenario-typo-auth.log` | 3 failures, then `Accepted` | No alert (below threshold) |
| `evidence/scenario-known-scanner-auth.log` with `--known` | 6 failures from a confirmed scanner | `KNOWN SOURCE` (Low). A success from it would still escalate |

## 3. Containment
- **If external and unauthorized:** Block source IP at perimeter firewall (`FortiGate`/`UFW`) and enable `fail2ban` rate-limiting.
- **If compromise is confirmed:** Isolate the host via EDR, terminate active suspicious sessions (`pkill -u <user>`), and rotate affected credentials/SSH keys immediately.

## 4. Eradication & Recovery
- Audit `~/.ssh/authorized_keys`, `/etc/passwd`, `crontab`, and `systemd` services for unauthorized persistence.
- Restore clean configuration baselines and re-enable normal network access after validation.

## 5. Lessons Learned
- Document timeline, root cause, and detection tuning opportunities in the incident ticket.
- Ask of every alert: could a rule change have made this faster or quieter? (Allowlist after owner confirmation, a "failures then success" correlation rule, a lower threshold for `root`.)
