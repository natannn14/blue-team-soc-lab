# Runbook: does stock rule `40112` fire after custom rule `100002`?

**Status: not done yet.** Nobody has run this test. Every "expected" below comes from
reading the Wazuh `v4.14.11` source, not from output of a manager. Nothing here is validated.

**Question:** five failed SSH logins fire `100002`; then a login from the same IP succeeds.
Does the stock rule `40112` fire on that success?

**Prediction from the source: no.** `40112` only remembers alerts of rules that were
already loaded when `40112` itself was read, and `100002` is loaded after it
([why](#what-the-source-says)). The controls below are built to show whether that is right.

**Scope:** read-only commands and `wazuh-logtest`. No restart, no rule or config change, no
live attack. All addresses are documentation addresses (TEST-NET, RFC 5737).

## Step 0: find the manager

The repo records two managers: a single-node Docker stack
([Phase 4 report](../reports/phase4-siem-detection.md)) and a direct install on the home
server `srv-npc` (`lab/README.md`, `evidence/phase5-wazuh-logtest-100002-srv-npc.png`).
Do not assume which one is up. A result only counts for the manager it ran on.

On each machine you can reach, in a `bash` shell:

```bash
# Docker case: list containers and find the one whose image is a Wazuh manager.
docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}'
# Direct install case.
systemctl is-active wazuh-manager
sudo ls -l /var/ossec/bin/wazuh-logtest
```

Then use **one** of these two blocks.

```bash
# Docker: type the container name you saw above.
read -r -p 'manager container name: ' MGR
m()  { docker exec -i "$MGR" "$@"; }
lt() { docker exec -i "$MGR" /var/ossec/bin/wazuh-logtest "$@" 2>&1; }
```

```bash
# Direct install.
sudo -v
m()  { sudo "$@"; }
lt() { sudo /var/ossec/bin/wazuh-logtest "$@" 2>&1; }
```

On Windows run these in WSL or Git Bash. Git Bash rewrites `/var/...` arguments into
Windows paths; `export MSYS_NO_PATHCONV=1` turns that off.

If neither case exists, stop. There is nothing to test on that machine.

## Step 1: preconditions (read-only)

**P1. Version.**

```bash
m /var/ossec/bin/wazuh-control info
```

Look at `WAZUH_VERSION`. This runbook was written from `v4.14.11`; with another version the
predictions may not hold. Result: `________`

**P2. Where rules are loaded from.**

```bash
m sed -n '/<ruleset>/,/<\/ruleset>/p' /var/ossec/etc/ossec.conf
m ls /var/ossec/etc/rules
```

Expected: `rule_dir` entries `ruleset/rules` and `etc/rules`. Write down the custom file
names: files from both directories are loaded in order of **file name**, so a name starting
with a letter loads after `0280-attack_rules.xml`. Result: `________`

**P3. Which custom rules exist.**

```bash
m grep -rnE 'id="(100002|100003|100004|100005)"' /var/ossec/etc/rules
```

- `100002` must be listed. If it is missing, stop.
- `100005` must **not** be listed. If it is, a `40112` result can no longer be read cleanly: stop.
- `100003`/`100004` may be listed (live demo). They do not interfere: `100003` only matches
  users starting with `lab-`, and no line below uses one.

Result: `________`

Check that `100002` is the rule in this repo (`frequency="5"`, `timeframe="300"`,
`if_matched_sid` 5760, group `authentication_failures`), using the file name printed above:

```bash
read -r -p 'file that holds 100002: ' F
m cat "/var/ossec/etc/rules/$F"
```

**P4. Stock rules present in this install.**

```bash
m grep -nE -A4 'id="(5710|5712|5715|5760)"' /var/ossec/ruleset/rules/0095-sshd_rules.xml
m grep -nE -A8 'id="40112"' /var/ossec/ruleset/rules/0280-attack_rules.xml
```

Expected for `40112`: `timeframe="240"`, `if_group authentication_success`,
`if_matched_group authentication_failures`, `same_source_ip`. Result: `________`

**P5. Nothing local overrides or competes.**

```bash
m grep -rnE 'overwrite="yes"|id="(5710|5712|5715|5760|40112)"|<if_sid>5715|<if_group>authentication_success' /var/ossec/etc/rules
m grep -E '^"?(192\.0\.2|198\.51\.100|203\.0\.113)\.' /var/ossec/etc/lists/malicious-ioc/malicious-ip
```

Expected: no output from either (the second may also say the file does not exist). A local
override of `40112` changes what is being tested. A TEST-NET address in the malicious IP list
would let stock rule `99903` (level 14) take the success line before `40112` (level 12) is
tried. Result: `________`

## Step 2: how to read the runs

- One `wazuh-logtest` process is one session: it keeps the state between lines. Each block
  below starts a new process, so each case starts empty. Never split one case over two runs.
- `-v` prints which rules were tried. On the success line, `Trying rule: 40112` without
  `*Rule 40112 matched` means `40112` was evaluated and found no earlier alert to use.
- The session reads the rule files from disk. It does not prove that the running manager
  loaded the same content, if files changed since the last start.

```bash
OUT=$(mktemp -d)   # raw output, outside the repository
show() { grep -nE "full event:|^[[:space:]]id: |WARNING|Trying rule: 40112 |Rule 40112 matched" "$OUT/$1.txt"; }
```

Read `show` output event by event: each `full event:` is followed by the final rule `id:`.
If a `WARNING` appears, read the whole file before trusting the run.

## Step 3: the question (M1)

Five failures, one success, same address, six different lines with four users.

```bash
# case M1: failed=5 kind=password ip=203.0.113.45 success=203.0.113.45 wait=0
lt -v > "$OUT/M1.txt" <<'EOF'
Dec  1 03:12:45 ubuntu sshd[1234]: Failed password for root from 203.0.113.45 port 52341 ssh2
Dec  1 03:12:47 ubuntu sshd[1234]: Failed password for admin from 203.0.113.45 port 52342 ssh2
Dec  1 03:12:49 ubuntu sshd[1234]: Failed password for ubuntu from 203.0.113.45 port 52343 ssh2
Dec  1 03:12:52 ubuntu sshd[1234]: Failed password for deploy from 203.0.113.45 port 52344 ssh2
Dec  1 03:12:55 ubuntu sshd[1234]: Failed password for deploy from 203.0.113.45 port 52345 ssh2
Dec  1 03:13:04 ubuntu sshd[1234]: Accepted password for deploy from 203.0.113.45 port 52347 ssh2
EOF
show M1
```

| Line | Expected by reading the rules | Result |
| :--- | :--- | :--- |
| 1 to 4 | `5760` | `____` |
| 5 | `100002` | `____` |
| 6 | `5715`, with `Trying rule: 40112` and no match | `____` |

- Line 5 is `100002`: the counter works and nothing else took the line. If it is not, stop:
  the success line cannot be interpreted.
- Line 6 is `5715`: `40112` did not use the `100002` alert. Alone this does **not** prove why;
  `40112` could be broken here. S1 settles that.
- Line 6 is `40112`: the prediction is wrong. It does not yet prove `100002` caused it: run
  M2 to M4.

## Step 4: is `40112` alive on this manager? (S1 to S5)

These use users that do not exist, which fire the stock rule `5712` (8 failures). `5712` is
loaded before `40112` and is in `authentication_failures`. `100002` counts only `5760`, so it
takes no part.

**S1, positive control:** 8 failures, then success, same address.

```bash
# case S1: failed=8 kind=invalid ip=203.0.113.45 success=203.0.113.45 wait=0
lt -v > "$OUT/S1.txt" <<'EOF'
Dec  1 03:20:01 ubuntu sshd[1234]: Failed password for invalid user guest1 from 203.0.113.45 port 50001 ssh2
Dec  1 03:20:02 ubuntu sshd[1234]: Failed password for invalid user guest2 from 203.0.113.45 port 50002 ssh2
Dec  1 03:20:03 ubuntu sshd[1234]: Failed password for invalid user guest3 from 203.0.113.45 port 50003 ssh2
Dec  1 03:20:04 ubuntu sshd[1234]: Failed password for invalid user guest4 from 203.0.113.45 port 50004 ssh2
Dec  1 03:20:05 ubuntu sshd[1234]: Failed password for invalid user guest5 from 203.0.113.45 port 50005 ssh2
Dec  1 03:20:06 ubuntu sshd[1234]: Failed password for invalid user guest6 from 203.0.113.45 port 50006 ssh2
Dec  1 03:20:07 ubuntu sshd[1234]: Failed password for invalid user guest7 from 203.0.113.45 port 50007 ssh2
Dec  1 03:20:08 ubuntu sshd[1234]: Failed password for invalid user guest8 from 203.0.113.45 port 50008 ssh2
Dec  1 03:20:09 ubuntu sshd[1234]: Accepted password for deploy from 203.0.113.45 port 50009 ssh2
EOF
show S1
```

Expected: lines 1 to 7 `5710`, line 8 `5712`, line 9 `40112`. Result: `________`

If line 9 is `40112`, the rule works here and the same success line is able to fire it: a
`5715` in M1 then points at the alert that came before, not at the rule. It does not prove the
load-order explanation by itself, but it matches it.

**S2, success from another address.**

```bash
# case S2: failed=8 kind=invalid ip=203.0.113.45 success=198.51.100.7 wait=0
lt -v > "$OUT/S2.txt" <<'EOF'
Dec  1 03:20:01 ubuntu sshd[1234]: Failed password for invalid user guest1 from 203.0.113.45 port 50001 ssh2
Dec  1 03:20:02 ubuntu sshd[1234]: Failed password for invalid user guest2 from 203.0.113.45 port 50002 ssh2
Dec  1 03:20:03 ubuntu sshd[1234]: Failed password for invalid user guest3 from 203.0.113.45 port 50003 ssh2
Dec  1 03:20:04 ubuntu sshd[1234]: Failed password for invalid user guest4 from 203.0.113.45 port 50004 ssh2
Dec  1 03:20:05 ubuntu sshd[1234]: Failed password for invalid user guest5 from 203.0.113.45 port 50005 ssh2
Dec  1 03:20:06 ubuntu sshd[1234]: Failed password for invalid user guest6 from 203.0.113.45 port 50006 ssh2
Dec  1 03:20:07 ubuntu sshd[1234]: Failed password for invalid user guest7 from 203.0.113.45 port 50007 ssh2
Dec  1 03:20:08 ubuntu sshd[1234]: Failed password for invalid user guest8 from 203.0.113.45 port 50008 ssh2
Dec  1 03:20:09 ubuntu sshd[1234]: Accepted password for deploy from 198.51.100.7 port 50009 ssh2
EOF
show S2
```

Expected: line 9 `5715`. Proves `40112` in S1 depended on the address. Result: `________`

**S3, one failure short of the threshold.**

```bash
# case S3: failed=7 kind=invalid ip=203.0.113.45 success=203.0.113.45 wait=0
lt -v > "$OUT/S3.txt" <<'EOF'
Dec  1 03:20:01 ubuntu sshd[1234]: Failed password for invalid user guest1 from 203.0.113.45 port 50001 ssh2
Dec  1 03:20:02 ubuntu sshd[1234]: Failed password for invalid user guest2 from 203.0.113.45 port 50002 ssh2
Dec  1 03:20:03 ubuntu sshd[1234]: Failed password for invalid user guest3 from 203.0.113.45 port 50003 ssh2
Dec  1 03:20:04 ubuntu sshd[1234]: Failed password for invalid user guest4 from 203.0.113.45 port 50004 ssh2
Dec  1 03:20:05 ubuntu sshd[1234]: Failed password for invalid user guest5 from 203.0.113.45 port 50005 ssh2
Dec  1 03:20:06 ubuntu sshd[1234]: Failed password for invalid user guest6 from 203.0.113.45 port 50006 ssh2
Dec  1 03:20:07 ubuntu sshd[1234]: Failed password for invalid user guest7 from 203.0.113.45 port 50007 ssh2
Dec  1 03:20:09 ubuntu sshd[1234]: Accepted password for deploy from 203.0.113.45 port 50009 ssh2
EOF
show S3
```

Expected: no `5712`, last line `5715`. Proves failures alone are not enough for `40112`; it
needs a composite alert. Result: `________`

**S4, success with no failures before it.**

```bash
# case S4: failed=0 kind=invalid ip=203.0.113.45 success=203.0.113.45 wait=0
lt -v > "$OUT/S4.txt" <<'EOF'
Dec  1 03:20:09 ubuntu sshd[1234]: Accepted password for deploy from 203.0.113.45 port 50009 ssh2
EOF
show S4
```

Expected: `5715`. Result: `________`

**S5, success after the 240 s window.** The window uses the clock of the manager when each
line arrives, not the date written in the line, so this one really waits 260 s. It stays
inside the 900 s idle limit of a session.

```bash
# case S5: failed=8 kind=invalid ip=203.0.113.45 success=203.0.113.45 wait=260
{ cat <<'EOF'
Dec  1 03:20:01 ubuntu sshd[1234]: Failed password for invalid user guest1 from 203.0.113.45 port 50001 ssh2
Dec  1 03:20:02 ubuntu sshd[1234]: Failed password for invalid user guest2 from 203.0.113.45 port 50002 ssh2
Dec  1 03:20:03 ubuntu sshd[1234]: Failed password for invalid user guest3 from 203.0.113.45 port 50003 ssh2
Dec  1 03:20:04 ubuntu sshd[1234]: Failed password for invalid user guest4 from 203.0.113.45 port 50004 ssh2
Dec  1 03:20:05 ubuntu sshd[1234]: Failed password for invalid user guest5 from 203.0.113.45 port 50005 ssh2
Dec  1 03:20:06 ubuntu sshd[1234]: Failed password for invalid user guest6 from 203.0.113.45 port 50006 ssh2
Dec  1 03:20:07 ubuntu sshd[1234]: Failed password for invalid user guest7 from 203.0.113.45 port 50007 ssh2
Dec  1 03:20:08 ubuntu sshd[1234]: Failed password for invalid user guest8 from 203.0.113.45 port 50008 ssh2
EOF
sleep 260
cat <<'EOF'
Dec  1 03:20:09 ubuntu sshd[1234]: Accepted password for deploy from 203.0.113.45 port 50009 ssh2
EOF
} | lt -v > "$OUT/S5.txt"
show S5
```

Expected: line 8 `5712`, line 9 `5715` even though the dates in the lines are one second
apart. Only meaningful if S1 fired `40112`. Result: `________`

## Step 5: only if M1 fired `40112` (M2 to M4)

If M1 line 6 was `5715`, skip this step: a negative control of something that never fired
proves nothing.

**M2, other address.**

```bash
# case M2: failed=5 kind=password ip=203.0.113.45 success=198.51.100.7 wait=0
lt -v > "$OUT/M2.txt" <<'EOF'
Dec  1 03:12:45 ubuntu sshd[1234]: Failed password for root from 203.0.113.45 port 52341 ssh2
Dec  1 03:12:47 ubuntu sshd[1234]: Failed password for admin from 203.0.113.45 port 52342 ssh2
Dec  1 03:12:49 ubuntu sshd[1234]: Failed password for ubuntu from 203.0.113.45 port 52343 ssh2
Dec  1 03:12:52 ubuntu sshd[1234]: Failed password for deploy from 203.0.113.45 port 52344 ssh2
Dec  1 03:12:55 ubuntu sshd[1234]: Failed password for deploy from 203.0.113.45 port 52345 ssh2
Dec  1 03:13:04 ubuntu sshd[1234]: Accepted password for deploy from 198.51.100.7 port 52347 ssh2
EOF
show M2
```

**M3, four failures, so `100002` cannot fire.**

```bash
# case M3: failed=4 kind=password ip=203.0.113.45 success=203.0.113.45 wait=0
lt -v > "$OUT/M3.txt" <<'EOF'
Dec  1 03:12:45 ubuntu sshd[1234]: Failed password for root from 203.0.113.45 port 52341 ssh2
Dec  1 03:12:47 ubuntu sshd[1234]: Failed password for admin from 203.0.113.45 port 52342 ssh2
Dec  1 03:12:49 ubuntu sshd[1234]: Failed password for ubuntu from 203.0.113.45 port 52343 ssh2
Dec  1 03:12:52 ubuntu sshd[1234]: Failed password for deploy from 203.0.113.45 port 52344 ssh2
Dec  1 03:13:04 ubuntu sshd[1234]: Accepted password for deploy from 203.0.113.45 port 52347 ssh2
EOF
show M3
```

**M4, success after 260 s.**

```bash
# case M4: failed=5 kind=password ip=203.0.113.45 success=203.0.113.45 wait=260
{ cat <<'EOF'
Dec  1 03:12:45 ubuntu sshd[1234]: Failed password for root from 203.0.113.45 port 52341 ssh2
Dec  1 03:12:47 ubuntu sshd[1234]: Failed password for admin from 203.0.113.45 port 52342 ssh2
Dec  1 03:12:49 ubuntu sshd[1234]: Failed password for ubuntu from 203.0.113.45 port 52343 ssh2
Dec  1 03:12:52 ubuntu sshd[1234]: Failed password for deploy from 203.0.113.45 port 52344 ssh2
Dec  1 03:12:55 ubuntu sshd[1234]: Failed password for deploy from 203.0.113.45 port 52345 ssh2
EOF
sleep 260
cat <<'EOF'
Dec  1 03:13:04 ubuntu sshd[1234]: Accepted password for deploy from 203.0.113.45 port 52347 ssh2
EOF
} | lt -v > "$OUT/M4.txt"
show M4
```

Expected for M2 to M4, if `40112` really follows `100002`: the success line is `5715`.
Results: M2 `____` M3 `____` M4 `____`

## Decision table

| Observed | Conclusion | Change in `detections/README.md` |
| :--- | :--- | :--- |
| S1 `40112`, M1 line 6 `5715` (predicted) | On this manager `40112` works but does not cover `100002` | Drop "use `40112`". Record that a success after `100002` alone is not detected. Deciding to deploy `100005` is a separate change, see the note below |
| S1 `40112`, M1 line 6 `40112`, M2 to M4 all `5715` | `40112` does follow `100002`. The load-order reading below is wrong or does not apply | Keep "use `40112`", remove the load-order warning, mark it checked with `wazuh-logtest` only |
| M1 `40112`, and M2, M3 or M4 also `40112` | Something other than `100002` is providing the match, or the reading of the address or window is wrong | No decision. Keep the output and find the earlier alert |
| S1 line 9 is not `40112` | The control failed: nothing can be concluded about `100002` | No change. Check P2 to P5 and that line 8 was `5712` |
| S2 or S5 show `40112` | The reading of `same_source_ip` or of the window is wrong | No decision until explained |
| M1 line 5 is not `100002`, or line 6 is another rule | The setup differs from the assumptions | No change. Record which rule appeared |

Whatever the result, it is a `wazuh-logtest` result: it says nothing about agent delivery,
decoding of this host's real log format, or active response.

**Note on `100005`.** It uses `if_matched_sid` 100002, which is only linked if `100002` is
already loaded. With this repo's file names, `wazuh-ssh-bruteforce-then-success.xml` sorts
**before** `wazuh-ssh-bruteforce.xml`, so by the source it would never match. A deployment
would need a file name that sorts after the file holding `100002`.

## Step 6: save and sanitize the evidence

```bash
cat "$OUT"/*.txt | grep -ohE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort -u   # only TEST-NET expected
grep -niE "$(hostname)|$(whoami)|/home/|token" "$OUT"/*.txt             # anything listed must be edited
```

Copy the outputs into one text file named `phase6-wazuh-logtest-40112.txt` in the evidence
folder (not `.log`: git ignores those). At the top write the UTC date, `WAZUH_VERSION`,
Docker or direct install, and the P2 to P5 results. Replace real host names, user names and
non-TEST-NET addresses with `<host>`, `<user>`, `<ip>`; this includes the container name if
it says anything about you. Do not paste `ossec.conf` beyond the `<ruleset>` block. Read
`git diff --staged` before committing.

## What the source says

All links are to the `v4.14.11` tag. These are readings of the code, not observed behavior.

- **Load order.** Rule files from all directories are sorted by file name
  ([rules-config.c](https://github.com/wazuh/wazuh/blob/v4.14.11/src/config/rules-config.c#L26-L47),
  [L382](https://github.com/wazuh/wazuh/blob/v4.14.11/src/config/rules-config.c#L382)).
- **The gap.** When a rule with `if_matched_group` is read, `OS_MarkGroup` marks the rules
  that are in the tree **at that moment**
  ([rules.c](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/rules.c#L1975-L1988),
  [rules_list.c](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/rules_list.c#L606-L647)).
  Only marked rules add their alerts to the list `40112` searches
  ([logtest.c](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/logtest.c#L364-L385)).
  No later pass that marks newly added rules was found.
- **Window clock.** An event is stamped with `time()` on arrival
  ([cleanevent.c](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/cleanevent.c#L595))
  and compared with the current time
  ([eventinfo.c](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/eventinfo.c#L322-L326)).
- **Counting.** The user name does not matter: the decoder extracts it and the address
  ([ssh decoders](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/decoders/0310-ssh_decoders.xml#L95-L100)),
  each line becomes [`5760`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml#L455),
  and `100002` asks only for the same address. PAM rule `5503` needs a PAM line, and none is
  used. [`5763`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml#L479)
  needs 8.
- **The stock rules.** [`40112`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0280-attack_rules.xml#L101-L112)
  and [`5715`](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml#L137),
  which is in `authentication_success`.
- **Sessions.** The tool reuses the session token between lines and removes the session on
  exit ([wazuh_logtest.py](https://github.com/wazuh/wazuh/blob/v4.14.11/framework/scripts/wazuh_logtest.py#L93-L150));
  idle sessions expire after
  [900 s](https://github.com/wazuh/wazuh/blob/v4.14.11/src/config/logtest-config.h#L18).
- **No active response.** A logtest session loads rules with active response linking off
  ([logtest.c](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/logtest.c#L470-L475),
  [rules.c](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/rules.c#L1909-L1912)),
  and its processing function
  ([logtest.c](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/logtest.c#L302-L391))
  only keeps the event in the session's memory. `Alert to be generated` is a message.

**Unknown:** what an actual manager does (the whole point of this runbook), whether the
installed package was built from exactly this source, and whether Wazuh intends the load-order
behavior. No documentation or issue about it was found.
