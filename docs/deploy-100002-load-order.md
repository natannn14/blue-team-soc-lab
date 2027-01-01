# Applying the `100002` load-order fix on `srv-npc`

**Status: not run on the server.** The file operations, `analysisd -t` and the
`wazuh-logtest` checks were rehearsed on a throwaway `wazuh/wazuh-manager:4.14.11` container,
without `sudo` or `systemctl`. The restart and the rollback after a restart were not.

**What changes:** only the **name** of the file that holds `100002`, from
`ssh-bruteforce.xml` to `0279-ssh-bruteforce.xml`. The content stays what the server has now.
Rule files load by name, and stock `40112` (`0280-attack_rules.xml`) only remembers alerts of
rules loaded before it ([why](wazuh-logtest-40112-runbook.md#what-the-source-says)).

**What you get:** after `100002` has fired, a login from the same address within 240 s raises
`40112` (level 12). It is Wazuh's stock rule, not one of this repo's. Read the
[false-positive cost](../detections/README.md#false-positive-cost-of-the-fix) first: your own
five typos followed by the right password will raise it.

This is for the direct install. Run in one `bash` shell, in order, and **stop at the first
step that does not give the expected output**.

## 1. Precheck (changes nothing)

```bash
R=/var/ossec/etc/rules
sudo /var/ossec/bin/wazuh-control info
sudo grep -rn 'id="100002"' /var/ossec/etc/rules
sudo find /var/ossec/etc/rules /var/ossec/ruleset/rules -name '0279-*'
sudo ls /var/ossec/ruleset/rules | grep -E '^(0095|0280)-'
sudo sed -n '/<ruleset>/,/<\/ruleset>/p' /var/ossec/etc/ossec.conf
sudo stat -c '%U:%G %a %n' "$R/ssh-bruteforce.xml"
```

Expected:

- version `v4.14.11`;
- **exactly one** line with `100002`, in `ssh-bruteforce.xml`. If another file also defines
  it, find out why before going on;
- `find` prints nothing;
- `0095-sshd_rules.xml` and `0280-attack_rules.xml`;
- `<rule_dir>etc/rules</rule_dir>` in the block. A `<rule_include>` list would change the
  load order; these steps do not cover that.

Then record how things look now:

```bash
lines() {  # lines <failures> <user part>: failures, then one success, same TEST-NET address
  for i in $(seq 1 "$1"); do
    printf 'Dec  1 03:30:%02d ubuntu sshd[1234]: Failed password for %s from 203.0.113.45 port %d ssh2\n' "$i" "$2" $((51000 + i))
  done
  echo 'Dec  1 03:30:59 ubuntu sshd[1234]: Accepted password for deploy from 203.0.113.45 port 51999 ssh2'
}
lt() { sudo /var/ossec/bin/wazuh-logtest 2>&1 | grep -E "^[[:space:]]id: |WARNING|ERROR|CRITICAL"; }
cfgtest() { sudo /var/ossec/bin/wazuh-analysisd -t 2>&1 | grep -E 'WARNING|ERROR|CRITICAL'; echo "--- end of config test ---"; }

cfgtest
lines 5 deploy | lt    # M1 now: 5760 x4, 100002, 5715
```

Write down any `WARNING` or `ERROR` that `cfgtest` already prints, so you can tell old
messages from new ones.

## 2. Back up, outside the rules directory

```bash
B=/root/wazuh-backup-100002
sudo install -d -m 700 "$B" &&
sudo cp -a "$R/ssh-bruteforce.xml" "$B/" &&
sudo cmp "$R/ssh-bruteforce.xml" "$B/ssh-bruteforce.xml" && echo backup-ok
```

## 3. Install under the new name, then remove the old one

Only after `backup-ok`. Owner and mode are those of `local_rules.xml` in the
`4.14.11` image (`wazuh:wazuh`, `660`).

```bash
sudo install -m 660 -o wazuh -g wazuh "$B/ssh-bruteforce.xml" "$R/0279-ssh-bruteforce.xml" &&
sudo cmp "$B/ssh-bruteforce.xml" "$R/0279-ssh-bruteforce.xml" &&
sudo rm "$R/ssh-bruteforce.xml"
sudo grep -rn 'id="100002"' /var/ossec/etc/rules    # one line, in 0279-ssh-bruteforce.xml
```

## 4. Config test: read the text

```bash
cfgtest
```

There must be no `WARNING` or `ERROR` that step 1 did not have. **Exit code 0 is not proof:**
with two files defining `100002`, `analysisd -t` still exits 0 and only prints
`WARNING: (7612): Rule ID '100002' is duplicated. Only the first occurrence will be considered.`
If you see it, a copy is still installed: later edits to one of the two files do
nothing.

## 5. Restart

```bash
date
sudo systemctl restart wazuh-manager
systemctl is-active wazuh-manager
sudo grep -E 'wazuh-analysisd: (WARNING|ERROR|CRITICAL)' /var/ossec/logs/ossec.log | tail -n 20
```

Expected: `active`, and no line newer than the `date` above that step 1 did not explain.
(`ossec.log` uses the manager's time zone setting, often UTC.)

## 6. Verify with `wazuh-logtest`

```bash
lines 5 deploy | lt                  # M1: 5760 x4, 100002, 40112
lines 8 deploy | lt                  # M5: 5760 x4, 100002, 5760 x3, 40112
lines 8 'invalid user guest' | lt    # S1: 5710 x7, 5712, 40112
lines 4 deploy | lt                  # benign: 5760 x4, 5715
```

These send the same kind of lines as the [runbook](wazuh-logtest-40112-runbook.md) cases.
`wazuh-logtest` reads the rules from disk, so it does not by itself prove what the running
manager loaded; step 5 does that part. It does not test active response, which is configured
by rule ID and should not depend on the file name. Check that a real `100002` still blocks.

## Rollback

```bash
sudo cp -a "$B/ssh-bruteforce.xml" "$R/ssh-bruteforce.xml" &&
sudo rm "$R/0279-ssh-bruteforce.xml"
cfgtest
sudo systemctl restart wazuh-manager
systemctl is-active wazuh-manager
lines 5 deploy | lt                  # back to: 5760 x4, 100002, 5715
```
