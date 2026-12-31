# Detection Content

Detection rules for this lab, mapped to MITRE ATT&CK. Each rule states
what it catches, how it was tested, and known false positives, because
a rule without tuning notes is not ready for a real SOC.

| Rule | Technique | Status | File |
| :--- | :--- | :--- | :--- |
| SSH brute-force (5 failures / 5 min / same IP) | T1110 Brute Force | **Deployed** on Wazuh 4.14.11 (2026-12-15), validated with `wazuh-logtest` and a live brute force: [report](../reports/phase4-siem-detection.md) | `wazuh-ssh-bruteforce.xml` |
| SSH brute-force (Sigma) | T1110 Brute Force | `test` status, portable format; threshold checked against the sample log by a unit test | `sigma-ssh-bruteforce.yml` |
| Login succeeded after a brute force (same IP, 10 min) | T1110 + T1078 | **Exercise, not deployed, not validated in Wazuh.** Wazuh ships a similar rule, `40112`, but it may not follow `100002`; see the comparison below | `wazuh-ssh-bruteforce-then-success.xml` |

## What Wazuh already ships

None of these ideas is new: Wazuh has stock rules for all of them. This table says
what each custom rule changes. It comes from reading the ruleset at `v4.14.11`, the
version this lab runs, not from a side-by-side test.

| Custom rule | Closest stock rule | Custom: threshold, window, level | Stock: threshold, window, level | What the custom rule changes |
| :--- | :--- | :--- | :--- | :--- |
| `100002` | [`5763`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) | 5 failures, 300 s, level 10 | 8 failures, 120 s, level 10 | Lower threshold and longer window, so it sees slower guessing. More false positives. Same idea |
| `100003` | [`5710`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) | single event, level 5 | single event, level 5 | Only picks out the `lab-` users of the live demo. No detection value outside it |
| `100004` | [`5712`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) | 5 failures, 300 s, level 10 | 8 failures, 120 s, level 10 | Same as `5712` for the demo's `lab-` users, with the threshold of `100002` |
| `100005` | [`40112`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0280-attack_rules.xml) | success up to 600 s after `100002`, level 13 | success up to 240 s after an `authentication_failures` alert from a rule loaded before it, level 12 | Longer window, one level higher. Follows only `100002`, which by the source `40112` does not (not tested) |

**Decision: on hold.** An earlier version of this page chose `40112` and said it already
covers a login after `100002`, because `100002` is in the `authentication_failures` group.
The rule loader in the `v4.14.11` source indicates otherwise: `40112` only remembers alerts
of rules loaded before it, and files are loaded by name, so `100002` comes too late.
`40112` would still follow the stock `5712` and `5763`. None of this has been run.
`100005` stays an exercise, not deployed, until the
[runbook](../docs/wazuh-logtest-40112-runbook.md) has been run.

**The gap that remains:** both rules need a brute-force alert first. A login that
succeeds *during* the failures, before the threshold, matches neither. Only the offline
replay (`scripts/demo.py`) reports that case today.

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
   a brute force" detection must **not** inherit the allowlist: a success from a known
   source after failures is still worth a human look (`scripts/demo.py` behaves the same way).
2. **Group repeats of one known account** (a stale service credential retrying every minute) into one alert instead of thirty. *Risk:* hides a slow attack that stays under the grouping window.
3. **Lower the threshold for `root`** and raise it for ordinary users. *Risk:* more noise from root typos; accept it, root should rarely log in.
4. **Fix the cause when it is ours.** A scanner with a stale key should get a valid key, not a silenced rule.

Every change is measured against the same logs: the offline replay (`make demo-scenarios`)
must keep returning *possible compromise* for `scenario-compromise-auth.log`.

## Checking the comparison on a Wazuh manager

Not done yet. The question is whether `40112` fires on a success after `100002`; reading
the source predicts that it does **not**. The exact commands, controls and decision table
are in the [`wazuh-logtest` runbook](../docs/wazuh-logtest-40112-runbook.md). It uses only
read-only commands and `wazuh-logtest`. Update this page only after running it.
