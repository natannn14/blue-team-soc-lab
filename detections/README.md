# Detection Content

Detection rules for this lab, mapped to MITRE ATT&CK. Each rule states
what it catches, how it was tested, and known false positives, because
a rule without tuning notes is not ready for a real SOC.

| Rule | Technique | Status | File |
| :--- | :--- | :--- | :--- |
| SSH brute-force (5 failures / 5 min / same IP) | T1110 Brute Force | **Deployed** on Wazuh 4.14.11 (2026-12-15), validated with `wazuh-logtest` and a live brute force: [report](../reports/phase4-siem-detection.md) | `wazuh-ssh-bruteforce.xml` |
| SSH brute-force (Sigma) | T1110 Brute Force | `test` status, portable format; threshold checked against the sample log by a unit test | `sigma-ssh-bruteforce.yml` |
| Login succeeded after a brute force (same IP, 10 min) | T1110 + T1078 | **Proposed, not deployed, not validated in Wazuh.** Its logic runs offline in `scripts/demo.py` | `wazuh-ssh-bruteforce-then-success.xml` |

## SSH Brute-Force

- **What it catches:** repeated failed SSH logins from one source IP,
  the classic credential-guessing pattern against Linux servers.
- **Why 5 in 5 minutes:** low enough to catch slow guessing early,
  high enough that a user mistyping a password twice does not page anyone.
- **Test case:** `evidence/sample-auth.log` contains 6 failed logins
  from `203.0.113.10` (TEST-NET documentation address) inside 5 minutes,
  followed by no successful login. Expected result: 1 alert, triage as
  unauthorized external attempt, contain by blocking the source IP.
- **False positives to tune:** legitimate admin behind NAT sharing an
  IP, automated health checks with a stale key, and vulnerability
  scanners. Allowlist known scanner / admin source IPs after confirming
  with the asset owner, never by guessing.
- **Triage link:** full response steps are in
  `playbooks/ir-ssh-bruteforce.md`.

## Tuning exercise: reducing false positives

Rule `100002` counts failures; it cannot tell a typo from guessing. These are
the changes I would make, in order, and what each one risks.

1. **Allowlist a confirmed source, but lower the level instead of deleting the alert.**
   After the owner of a scanner or admin jump host confirms its IP (never by guessing),
   add a child rule that downgrades it:
   ```xml
   <!-- Example only, not deployed. 198.51.100.20 is a TEST-NET address. -->
   <rule id="100020" level="3">
     <if_sid>100002</if_sid>
     <srcip>198.51.100.20</srcip>
     <description>Brute-force threshold from a confirmed scanner (owner confirmed).</description>
   </rule>
   ```
   *Risk:* a compromised scanner now fails quietly. That is why the "login succeeded after
   a brute force" rule above must **not** inherit the allowlist: a success from a known
   source after failures is still worth a human look (`scripts/demo.py` behaves the same way).
2. **Group repeats of one known account** (a stale service credential retrying every minute) into one alert instead of thirty. *Risk:* hides a slow attack that stays under the grouping window.
3. **Lower the threshold for `root`** and raise it for ordinary users. *Risk:* more noise from root typos; accept it, root should rarely log in.
4. **Fix the cause when it is ours.** A scanner with a stale key should get a valid key, not a silenced rule.

Every change is measured against the same logs: the offline replay (`make demo-scenarios`)
must keep returning *possible compromise* for `scenario-compromise-auth.log`.

## Validating the proposed rule (`100005`) on a Wazuh manager

Not done yet. To validate, copy `wazuh-ssh-bruteforce-then-success.xml` to
`/var/ossec/etc/rules/`, restart the manager, then run `/var/ossec/bin/wazuh-logtest`
and paste, in order, five failures and one success from the same address:

```text
Dec  1 03:12:45 ubuntu sshd[1234]: Failed password for root from 203.0.113.45 port 52341 ssh2
Dec  1 03:12:47 ubuntu sshd[1234]: Failed password for admin from 203.0.113.45 port 52342 ssh2
Dec  1 03:12:49 ubuntu sshd[1234]: Failed password for ubuntu from 203.0.113.45 port 52343 ssh2
Dec  1 03:12:52 ubuntu sshd[1234]: Failed password for deploy from 203.0.113.45 port 52344 ssh2
Dec  1 03:12:55 ubuntu sshd[1234]: Failed password for deploy from 203.0.113.45 port 52345 ssh2
Dec  1 03:13:04 ubuntu sshd[1234]: Accepted password for deploy from 203.0.113.45 port 52347 ssh2
```

Expected: `100002` on the fifth line and `100005` on the sixth. A success from a
different address, or one before the failures, must **not** fire it. Add the
`logtest` screenshot to `evidence/` and update the status above only after it passes.
