# Detection Content

Detection rules for this lab, mapped to MITRE ATT&CK. Each rule states
what it catches, how it was tested, and known false positives, because
a rule without tuning notes is not ready for a real SOC.

| Rule | Technique | Status | File |
| :--- | :--- | :--- | :--- |
| SSH brute-force (5 failures / 5 min / same IP) | T1110 Brute Force | **Deployed** on Wazuh 4.14.11 (2026-12-15), validated with `wazuh-logtest` and a live brute force: [report](../reports/phase4-siem-detection.md) | `wazuh-ssh-bruteforce.xml` |
| SSH brute-force (Sigma) | T1110 Brute Force | `test` status, portable format; threshold checked against the sample log by a unit test | `sigma-ssh-bruteforce.yml` |
| Login succeeded after a brute force (same IP, 10 min) | T1110 + T1078 | **Exercise, not deployed, not validated in Wazuh** (CI only checks that it loads). Wazuh ships a similar rule, `40112`, which this lab relies on instead; see the comparison below | `wazuh-ssh-bruteforce-then-success.xml` |

## What Wazuh already ships

None of these ideas is new: Wazuh has stock rules for all of them. This table says
what each custom rule changes. It comes from reading the ruleset at `v4.14.11`, the
version this lab runs, not from a side-by-side test.

| Custom rule | Closest stock rule | Custom: threshold, window, level | Stock: threshold, window, level | What the custom rule changes |
| :--- | :--- | :--- | :--- | :--- |
| `100002` | [`5763`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) | 5 failures, 300 s, level 10 | 8 failures, 120 s, level 10 | Lower threshold and longer window, so it sees slower guessing. More false positives. **Cost, seen in `wazuh-logtest`:** with it installed, 8 failures for an existing user do not fire `5763` ([details](#what-100002-costs)). Not fixed. The missing compromise alert that came with it is fixed in the repo, [not yet on the server](#the-gap-after-100002-and-the-fix) |
| `100003` | [`5710`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) | single event, level 5 | single event, level 5 | Only picks out the `lab-` users of the live demo. No detection value outside it |
| `100004` | [`5712`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml) | 5 failures, 300 s, level 10 | 8 failures, 120 s, level 10 | Same as `5712` for the demo's `lab-` users, with the threshold of `100002` |
| `100005` | [`40112`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0280-attack_rules.xml) | success up to 600 s after `100002`, level 13 | success up to 240 s after an `authentication_failures` alert from a rule loaded before it, level 12 | Longer window, one level higher. Meant to follow `100002`, which `40112` did not in the `wazuh-logtest` run. Not deployed; whether it can link to `100002` depends on file names, see below |

## The gap after `100002` and the fix

**State: fixed in the repo and in the CI engine, not yet deployed on the server.** Until the
[steps](../docs/deploy-100002-load-order.md) are applied, on `srv-npc` a success after only
`100002` still raises no compromise alert.

### Observed on the server before the fix

`wazuh-logtest`, 2026-12-31, direct install on `srv-npc`, with the file named
`ssh-bruteforce.xml` ([filtered output](../evidence/phase6-wazuh-logtest-40112.txt)):

- `M1`: five failed passwords ended as `5760` four times and then `100002`. The success
  from the same address ended as `5715`: stock `40112` was tried and did not match.
- `S1`: eight failures for unknown users ended as `5712`, and the success fired `40112`.
- `M5`: eight failures for one existing user. The fifth ended as `100002`, the eighth as
  `5760` with `5763` tried and not matched, and the success as `5715`.

Explained by the source, not by the server run: Wazuh `v4.14.11` loads rule files by name,
and `40112` only remembers alerts of rules loaded before it, so `100002` came too late.

Limits: `wazuh-logtest` does not prove agent delivery, decoding of the real log format or
active response. Also checked on the server: `100002` is present, `100005` is absent,
`100003`/`100004` are present, and no local rule matched the override search. Not reported:
the `<ruleset>` block, the full file that holds `100002`, the installed stock rules, the
malicious IP list and controls `S2` to `S5`.

### Expected on the server after the fix

The fix changes no rule line: the file that holds `100002` is installed as
`0279-ssh-bruteforce.xml`, so it loads before `0280-attack_rules.xml`. The alert on the
success is Wazuh's own `40112`. Measured on the CI engine (`4.14.11`) only:

| Input, one source address | Before (old name) | After (new name) |
| :--- | :--- | :--- |
| `M1`: 5 failures, success | `5760` x4, `100002`, `5715` | `5760` x4, `100002`, **`40112`** |
| `M5`: 8 failures, success | `5760` x4, `100002`, `5760` x3, `5715` | `5760` x4, `100002`, `5760` x3, **`40112`** |
| 12 failures, success | `5760` x4, `100002`, `5760` x4, `100002`, `5760` x2, `5715` | same, then **`40112`** |
| `S1`: 8 unknown users, success | `5710` x7, `5712`, `40112` | unchanged |

Options measured on the same engine, success line of `M1` / `M5`:

| Option | `M1` | `M5` | Verdict |
| :--- | :--- | :--- | :--- |
| (a) File name only: `0100-` or `0279-` | `40112` | `40112` | **Chosen (`0279-`)**: no new rule, no rule line changed |
| (b) `100002` level 7, 9, 11 or 12, old name | `5715` | `5715` | Does not close the gap |
| (c) `0279-` name and level 9 or 11 | `40112` | `40112` | The level change is not needed |
| (d) `100005` next to `100002`, old server name | `100005` | `100005` | Works, but adds a second custom rule for what `40112` already does |

With level 7 or 9, `5763` fired on the ninth failure of a 12-failure run. That is a change to
`100002` itself and was left out.

### False-positive cost of the fix

| Case, CI engine | Success line | Compromise alert |
| :--- | :--- | :--- |
| A real user mistypes 5 times, then logs in (same input as `M1`) | `40112` | **Yes. This is a false positive you will get** |
| Same, logging in with a key | `40112` | **Yes** |
| A second login right after that one | `40112` | **Yes, every login from that address in the window** |
| 4 failures, then success | `5715` | No |
| 5 failures, success from another address | `5715` | No |
| 5 failures, success 200 s later | `40112` | Yes (local run only) |
| 5 failures, success 260 s later | `5715` | No (local run only) |

The window is the 240 s of `40112`, counted on the manager's clock. The two timed rows were
run once by hand with `sleep` inside a `wazuh-logtest` session; CI does not repeat them.
Behind NAT, the login can be a different person or machine than the one that failed.

Side effects of the new order:

- In the stock `4.14.11` ruleset, `40112` is the only rule that refers to a group of
  `100002` (`local`, `sshd`, `brute_force`, `authentication_failures`) by name. No other
  stock rule gains a link.
- The success line is now `40112`, level 12, **instead of** `5715`. It is not in the
  `authentication_success` group, so a count of successful logins by that group misses it.
- Level 12 is the image's default `email_alert_level`; e-mail is off by default there. The
  server's settings were not seen.
- `100004` (live demo) is in `soclab-live.xml`, which still loads after `40112`: a success
  after only `100004` raises no compromise alert. The `lab-` users do not exist, so only a
  login as another user from the same address would be missed.

### Still not detected

- A login **before** the fifth failure, including between failures (`scripts/demo.py`
  reports this offline; it is not a live detection).
- A login from **another address** than the failures, for example guessing spread over hosts.
- A login more than 240 s after the last `100002` alert (it fires every fifth failure), and
  guessing slower than 5 in 300 s.
- A login that active response blocks first: the lab's configuration drops the address for
  120 s after `100002`, so on the server the case that matters is a login after the block
  ends, or from a session already open. Not tested.

Not proven: anything on the server itself, agent delivery, decoding of the real log format,
active response, and a fast burst on a running manager (it matches on several threads;
`wazuh-logtest` handles one line at a time).

**File names matter now.** Installing the repo file under its repo name,
`wazuh-ssh-bruteforce.xml`, brings the gap back. Keeping the old `ssh-bruteforce.xml` beside
the new file gives `WARNING (7612)` for the duplicate ID: the first file loaded wins
(`0279-`), edits to the other one do nothing, and `analysisd -t` still exits 0.

`100005` stays an exercise, not deployed, and it is not the fix. If it were deployed next to
`0279-ssh-bruteforce.xml`, it would take the success line from `40112` (level 13 over 12).

## What `100002` costs

This is a cost of a rule written in this repo, and it is **not fixed**.

**Stock `5763` does not fire** for an existing user, before or after the fix above, including
on the 8th and 12th failure. The brute force is still alerted, by `100002`, but nothing
reacts to `5763` itself.

**Explained by the source:** `100002` is the cause. When it fires, it marks
the most recent earlier `5760` alert with level 10, and the fifth failure is stored as
`100002`, not as `5760`. `5763` (8 failures in 120 s, level 10) stops counting at an alert
already marked with its level or higher, so it never collects enough. Unknown users go
through `5710`/`5712`, which `100002` does not count.

**Control, run in CI** (case `M6` of the
[runbook](../docs/wazuh-logtest-40112-runbook.md#case-m6-control-without-100002)): the `M5`
lines on the stock `4.14.11` image without `100002` ended as `5760` seven times, then `5763`
on the eighth failure, and `40112` on the success. It was not run on the server, and the rule
was never removed from it.

## What CI checks

`make wazuh-test` ([script](../scripts/wazuh_engine_check.py)) loads the repo's rules in a
real `wazuh-analysisd` from the `wazuh/wazuh-manager:4.14.11` image, pinned by digest, and
asserts the final rule and level of every line with `wazuh-logtest`. It fails on any warning
or error while loading, and it also breaks the rules on purpose to show that the check
notices, among them the old file name and a leftover second copy. It needs docker or podman.

One case repeats `M1` with the program name `sshd-session`: the stock decoder and the rules
give the same result. That is a renamed test line, not a log from a newer OpenSSH host.

Two setups are asserted: **before the fix** (`ssh-bruteforce.xml`, which must reproduce what
the server showed) and **with the fix** (`0279-ssh-bruteforce.xml`). `soclab-live.xml` keeps
its name. That the server's content equals the repo's is assumed: the full files were not
reported. `100005` is not deployed, so it keeps its repo name and CI only checks that it
loads.

It proves what this engine does with these rules and these lines. It does **not** prove
anything about the server's own files and configuration, agent delivery or active response.
It does not catch every change either: with `timeframe` cut to one second the check still
passed when tried, because the test lines arrive at once.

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

Cases `M1`, `S1` and `M5` were run on 2026-12-31, before the fix; the result is [above](#observed-on-the-server-before-the-fix). The exact
commands, controls and decision table are in the
[`wazuh-logtest` runbook](../docs/wazuh-logtest-40112-runbook.md). It uses only read-only
commands and `wazuh-logtest`. The control `M6` runs [in CI](#what-ci-checks), not on the server. Still open: the unreported
preconditions and `S2` to `S5`.
