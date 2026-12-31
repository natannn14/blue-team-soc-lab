# Detection Content

Detection rules for this lab, mapped to MITRE ATT&CK. Each rule states
what it catches, how it was tested, and known false positives, because
a rule without tuning notes is not ready for a real SOC.

| Rule | Technique | Status | File |
| :--- | :--- | :--- | :--- |
| SSH brute-force (5 failures / 5 min / same IP) | T1110 Brute Force | **Deployed** on Wazuh 4.14.11 (2026-12-15), validated with `wazuh-logtest` and a live brute force: [report](../reports/phase4-siem-detection.md) | `wazuh-ssh-bruteforce.xml` |
| SSH brute-force (Sigma) | T1110 Brute Force | `test` status, portable format; threshold checked against the sample log by a unit test | `sigma-ssh-bruteforce.yml` |
| Login succeeded after a brute force (same IP, 10 min) | T1110 + T1078 | **Exercise, not deployed, not validated in Wazuh.** Wazuh already ships this detection as rule `40112`; see the comparison below | `wazuh-ssh-bruteforce-then-success.xml` |

## What Wazuh already ships

None of these ideas is new: Wazuh has stock rules for all of them. This table says
what each custom rule changes. It comes from reading the ruleset at `v4.14.11`, the
version this lab runs, not from a side-by-side test.

| Custom rule | Closest stock rule | Custom: threshold, window, level | Stock: threshold, window, level | What the custom rule changes |
| :--- | :--- | :--- | :--- | :--- |
| `100002` | [`5763`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) | 5 failures, 300 s, level 10 | 8 failures, 120 s, level 10 | Lower threshold and longer window, so it sees slower guessing. More false positives. Same idea |
| `100003` | [`5710`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) | single event, level 5 | single event, level 5 | Only picks out the `lab-` users of the live demo. No detection value outside it |
| `100004` | [`5712`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) | 5 failures, 300 s, level 10 | 8 failures, 120 s, level 10 | Same as `5712` for the demo's `lab-` users, with the threshold of `100002` |
| `100005` | [`40112`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0280-attack_rules.xml) | success up to 600 s after `100002`, level 13 | success up to 240 s after any `authentication_failures` alert, level 12 | Longer window, one level higher. Narrower: only follows `100002` |

**Decision: use `40112`, do not deploy `100005`.** `100002` is in the
`authentication_failures` group, so by the rule definitions `40112` already covers a
login from the same IP up to 240 s after it. `40112` also follows `5712` and `5763`,
which `100005` does not. A longer window alone does not justify a second rule for the
same event. `100005` stays here as an exercise.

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
   a brute force" detection (`40112`) must **not** inherit the allowlist: a success from a known
   source after failures is still worth a human look (`scripts/demo.py` behaves the same way).
2. **Group repeats of one known account** (a stale service credential retrying every minute) into one alert instead of thirty. *Risk:* hides a slow attack that stays under the grouping window.
3. **Lower the threshold for `root`** and raise it for ordinary users. *Risk:* more noise from root typos; accept it, root should rarely log in.
4. **Fix the cause when it is ours.** A scanner with a stale key should get a valid key, not a silenced rule.

Every change is measured against the same logs: the offline replay (`make demo-scenarios`)
must keep returning *possible compromise* for `scenario-compromise-auth.log`.

## Checking the comparison on a Wazuh manager

Not done yet. With `100002` deployed and `100005` **not** deployed, run
`/var/ossec/bin/wazuh-logtest` and paste, in one session and in order, five failures
and one success from the same address:

```text
Dec  1 03:12:45 ubuntu sshd[1234]: Failed password for root from 203.0.113.45 port 52341 ssh2
Dec  1 03:12:47 ubuntu sshd[1234]: Failed password for admin from 203.0.113.45 port 52342 ssh2
Dec  1 03:12:49 ubuntu sshd[1234]: Failed password for ubuntu from 203.0.113.45 port 52343 ssh2
Dec  1 03:12:52 ubuntu sshd[1234]: Failed password for deploy from 203.0.113.45 port 52344 ssh2
Dec  1 03:12:55 ubuntu sshd[1234]: Failed password for deploy from 203.0.113.45 port 52345 ssh2
Dec  1 03:13:04 ubuntu sshd[1234]: Accepted password for deploy from 203.0.113.45 port 52347 ssh2
```

Expected from reading the rules: `100002` on the fifth line and the stock rule `40112`
on the sixth. In a new session, a success from a different address, or one before the
failures, must **not** fire `40112`. If the result differs, the decision above is wrong
and has to change.

Optional, on a test manager only: copy `wazuh-ssh-bruteforce-then-success.xml` to
`/var/ossec/etc/rules/`, restart the manager and repeat. Both rules then match the sixth
line; record which one is reported, because this repo does not know. Remove the file afterwards.

Add the `logtest` output to `evidence/` and update this section only after running it.
