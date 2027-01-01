# Detection Content

Detection rules for this lab, mapped to MITRE ATT&CK. Each rule states
what it catches, how it was tested, and known false positives, because
a rule without tuning notes is not ready for a real SOC.

| Rule | Technique | Status | File |
| :--- | :--- | :--- | :--- |
| SSH brute-force (5 failures / 5 min / same IP) | T1110 Brute Force | **Deployed** on Wazuh 4.14.11 (2026-12-15), validated with `wazuh-logtest` and a live brute force: [report](../reports/phase4-siem-detection.md) | `wazuh-ssh-bruteforce.xml` |
| SSH brute-force (Sigma) | T1110 Brute Force | `test` status, portable format; threshold checked against the sample log by a unit test | `sigma-ssh-bruteforce.yml` |
| Login succeeded after a brute force (same IP, 10 min) | T1110 + T1078 | **Exercise, not deployed, not validated in Wazuh** (CI only checks that it loads). Wazuh ships a similar rule, `40112`, which did not fire after `100002` in a `wazuh-logtest` run; see the comparison below | `wazuh-ssh-bruteforce-then-success.xml` |

## What Wazuh already ships

None of these ideas is new: Wazuh has stock rules for all of them. This table says
what each custom rule changes. It comes from reading the ruleset at `v4.14.11`, the
version this lab runs, not from a side-by-side test.

| Custom rule | Closest stock rule | Custom: threshold, window, level | Stock: threshold, window, level | What the custom rule changes |
| :--- | :--- | :--- | :--- | :--- |
| `100002` | [`5763`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) | 5 failures, 300 s, level 10 | 8 failures, 120 s, level 10 | Lower threshold and longer window, so it sees slower guessing. More false positives. **Cost, seen in `wazuh-logtest`:** with it installed, 8 failures for an existing user did not fire `5763`, and the login that followed raised no compromise alert ([details](#what-100002-costs)). Not fixed |
| `100003` | [`5710`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) | single event, level 5 | single event, level 5 | Only picks out the `lab-` users of the live demo. No detection value outside it |
| `100004` | [`5712`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) | 5 failures, 300 s, level 10 | 8 failures, 120 s, level 10 | Same as `5712` for the demo's `lab-` users, with the threshold of `100002` |
| `100005` | [`40112`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0280-attack_rules.xml) | success up to 600 s after `100002`, level 13 | success up to 240 s after an `authentication_failures` alert from a rule loaded before it, level 12 | Longer window, one level higher. Meant to follow `100002`, which `40112` did not in the `wazuh-logtest` run. Never tested; whether it can link to `100002` depends on file names, see below |

**Decision (2026-12-31): the gap is recorded and nothing new is deployed.** On the
manager tested (direct install on `srv-npc`), the stock rule `40112` works, but it did
not fire on a success after `100002`. **A success after only `100002` raises no
compromise alert.** For an existing user that held even after eight failures (`M5`).

Observed with `wazuh-logtest`
([filtered output](../evidence/phase6-wazuh-logtest-40112.txt)):

- `M1`: five failed passwords ended as `5760` four times and then `100002`. The success
  from the same address ended as `5715`: `40112` was tried and did not match.
- `S1`: eight failures for unknown users ended as `5712`, and the success fired `40112`.
- `M5`: eight failures for one existing user. The fifth ended as `100002`, the eighth as
  `5760` with `5763` tried and not matched, and the success as `5715`.

Explained by the source, not by the server run: Wazuh `v4.14.11` loads rule files by name, and
`40112` only remembers alerts of rules loaded before it, so `100002` comes too late. The
manager reports `v4.14.11`, revision `rc2`, which is the stage the tag's own
[`VERSION.json`](https://github.com/wazuh/wazuh/blob/v4.14.11/VERSION.json) states. An earlier version of this page chose the stock rule,
assuming the group name `authentication_failures` was enough.

Limits: `wazuh-logtest` does not prove agent delivery, decoding of the real log format or
active response. Also checked on the server: `100002` is present, `100005` is absent,
`100003`/`100004` are present, and no local rule matched the override search. Not reported:
the `<ruleset>` block, the full file that holds `100002`, the installed stock rules, the
malicious IP list and controls `S2` to `S5`.

`100005` stays an exercise, not deployed, and it is **not** the fix: it was never tested.

**File names differ, and load order depends on them.** The repo's
`wazuh-ssh-bruteforce.xml` is deployed on that server as `ssh-bruteforce.xml`. With the
repo names, `wazuh-ssh-bruteforce-then-success.xml` sorts before the `100002` file, so by
the source `100005` would never match. Next to the server's `ssh-bruteforce.xml` it would
sort after it, so that reason does not hold there. CI loads it next to `ssh-bruteforce.xml`
without a warning; whether it matches has not been run in either case.

**Other gap:** `40112` needs a brute-force alert first. A login that succeeds *during*
the failures, before the threshold, does not get it. Only the offline replay
(`scripts/demo.py`) reports that case, and it is not a live detection.

## What `100002` costs

This is a cost of a rule written in this repo, and it is **not fixed**.

**Observed** (`M5`, `wazuh-logtest`): with `100002` installed, eight failed passwords for
an existing user from one address did not fire the stock `5763`, and the login that
followed raised no compromise alert. The brute force itself was still alerted, by
`100002` on the fifth failure.

**Explained by the source:** `100002` is the cause. When it fires, it marks
the most recent earlier `5760` alert with level 10, and the fifth failure is stored as
`100002`, not as `5760`. `5763` (8 failures in 120 s, level 10) stops counting at an alert
already marked with its level or higher, so it never collects enough, and the `40112` that
would follow it never gets an alert to use. Unknown users go through `5710`/`5712`, which
`100002` does not count.

**Control, run in CI** (case `M6` of the
[runbook](../docs/wazuh-logtest-40112-runbook.md#case-m6-control-without-100002)): the `M5`
lines on the stock `4.14.11` image without `100002` ended as `5760` seven times, then `5763`
on the eighth failure, and `40112` on the success. With `100002` the same engine gave `5760`
and `5715`. So on that engine the rule causes the difference. It was not run on the server,
and the rule was never removed from it. Not tested either: more than eight failures, and
active response. Changing the rule is a separate decision.

## What CI checks

`make wazuh-test` ([script](../scripts/wazuh_engine_check.py)) loads the repo's rules in a
real `wazuh-analysisd` from the `wazuh/wazuh-manager:4.14.11` image, pinned by digest, and
asserts the final rule and level of every line with `wazuh-logtest`. It fails on any warning
or error while loading, and it also breaks the rules on purpose to show that the check
notices. It needs docker or podman.

The rule files are installed as `ssh-bruteforce.xml` and `soclab-live.xml`, the names seen
on the server. That their content there equals the repo's is assumed: the full files were
not reported. `100005` is not deployed, so it keeps its repo name and CI only checks that it
loads.

It proves what this engine does with these rules and these lines. It does **not** prove
anything about the server's own files and configuration, agent delivery or active response,
and it does not fix the gap. It does not catch every change either: with `timeframe` cut to
one second, or with the `authentication_failures` group removed from `100002`, the check
still passed when tried, because the test lines arrive at once and no asserted rule follows
that group.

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

Cases `M1`, `S1` and `M5` were run on 2026-12-31; the result is the decision above. The exact
commands, controls and decision table are in the
[`wazuh-logtest` runbook](../docs/wazuh-logtest-40112-runbook.md). It uses only read-only
commands and `wazuh-logtest`. The control `M6` runs [in CI](#what-ci-checks), not on the server. Still open: the unreported
preconditions and `S2` to `S5`.
