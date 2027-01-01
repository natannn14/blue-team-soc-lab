#!/usr/bin/env python3
"""Offline replay of the SSH brute-force detection (MITRE ATT&CK T1110).

Reads the sample auth log, applies the same logic as the Sigma rule in
detections/sigma-ssh-bruteforce.yml (>= 5 "Failed password" events from
one source IP inside 5 minutes) and prints the alert a SOC analyst
would triage.

For every source IP that trips the rule it also gives a triage verdict
(attempt, known source or possible compromise), because an alert is only
the start of the work: what matters is whether a login then succeeded
from the same address. Usage:

    python3 scripts/demo.py [LOG] [--known IP,IP] [--expect-no-alert]

This is an offline replay for a 1-command demo. It is NOT a live Wazuh
manager: the live validation (custom rule 100002, level 10, alert in
about 1 s) is documented in reports/phase4-siem-detection.md.

Stdlib only. Exit code 0 when the detection fires as expected on the
sample log, 1 when it does not.
"""

import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

THRESHOLD = 5
WINDOW = timedelta(minutes=5)
LOG_PATH = Path(__file__).resolve().parent.parent / "evidence" / "sample-auth.log"

# The username is attacker-controlled and may contain spaces, "from <ip>" or
# "Accepted ...". Both patterns are anchored to the syslog header and to the end
# of the line, so only the text sshd itself writes decides the event type and IP.
HEADER = (
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+"
    r"sshd(?:-session)?\[\d+\]: "
)
FAILED = re.compile(
    HEADER + r"Failed password for (?:invalid user )?(?P<user>.+) "
    r"from (?P<ip>\S+) port \d+ ssh2$"
)
ACCEPTED = re.compile(
    HEADER + r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?$"
)


def _stamp(match):
    # Syslog has no year. A fixed leap year keeps "Feb 29" parseable and avoids
    # the strptime deprecation warning; only the ordering inside one log matters.
    return datetime.strptime(
        f"2000 {match['month']} {match['day']} {match['time']}", "%Y %b %d %H:%M:%S"
    )


def parse_events(lines):
    failures = defaultdict(list)
    successes = []
    for line in lines:
        match = FAILED.search(line)
        if match:
            stamp = _stamp(match)
            failures[match["ip"]].append((stamp, match["user"]))
            continue
        match = ACCEPTED.search(line)
        if match:
            successes.append((match["ip"], match["user"]))
    return failures, successes


def first_alert(events):
    """Return (start, end, users) for the first window reaching THRESHOLD."""
    for start in range(len(events)):
        window = [e for e in events[start:] if e[0] - events[start][0] <= WINDOW]
        if len(window) >= THRESHOLD:
            return window[0][0], window[THRESHOLD - 1][0], [u for _, u in window]
    return None


def parse_accepted(lines):
    """Return [(timestamp, ip, user)] for every successful sshd login."""
    accepted = []
    for line in lines:
        match = ACCEPTED.search(line)
        if match:
            stamp = _stamp(match)
            accepted.append((stamp, match["ip"], match["user"]))
    return accepted


# Verdicts, from most to least urgent. They map to the decision guide in
# playbooks/ir-ssh-bruteforce.md and to the cases in playbooks/triage-casebook.md.
COMPROMISE = "POSSIBLE COMPROMISE"
KNOWN_SOURCE = "KNOWN SOURCE"
ATTEMPT = "ATTEMPT"
NO_ALERT = "NO ALERT"


def classify(events, accepted, known_ips=(), ip=None):
    """Triage one source IP.

    events    -- sorted [(timestamp, user)] of failed logins from the IP
    accepted  -- [(timestamp, ip, user)] of every successful login in the log
    known_ips -- sources already confirmed with their owner (admin, scanner)

    Returns (verdict, severity, reason, next_action).

    When the alert fires, a success counts if it comes from the SAME IP at or
    after the first failure of the alert window (including during the failures):
    a success from another address says nothing about this attacker, and a
    success before the alert window is treated as an earlier login.

    Below the threshold there is no alert, but a login after or between the
    failures is still reported, never dropped.
    """
    hit = first_alert(events)
    if not hit:
        logins = [a for a in accepted if a[1] == ip and a[0] >= events[0][0]]
        if logins:
            when, _, user = min(logins, key=lambda a: a[0])
            if when < events[-1][0]:
                return (
                    NO_ALERT, "Info",
                    f"{len(events)} failure(s) with a login as {user} at {when:%H:%M:%S} between them: below threshold, review needed",
                    "review the login and confirm it with the account owner",
                )
            tried = {u for _, u in events}
            if len(events) <= 3 and tried == {user}:
                return (
                    NO_ALERT, "Info",
                    f"{len(events)} failure(s) then a login as {user}: below threshold, looks like a typo",
                    "no action; do not open an incident",
                )
            return (
                NO_ALERT, "Info",
                f"{len(events)} failure(s) ({len(tried)} user(s) tried) then a login as {user}: below threshold, review needed",
                "review the login and confirm it with the account owner",
            )
        return NO_ALERT, "Info", f"{len(events)} failure(s), below threshold", "no action"

    start, fired_at, _ = hit
    success = [a for a in accepted if a[1] == ip and a[0] >= start]
    if success:
        when, _, user = min(success, key=lambda a: a[0])
        timing = (
            "after the threshold was reached"
            if when >= fired_at
            else "during the failures before the threshold was reached"
        )
        return (
            COMPROMISE, "High",
            f"login accepted for '{user}' at {when:%H:%M:%S}, {timing}",
            "escalate now; isolate the host, kill the session, rotate credentials (playbook section 3)",
        )
    if ip in known_ips:
        return (
            KNOWN_SOURCE, "Low",
            "threshold reached, but the source is on the confirmed-known list",
            "confirm with the owner and tune the rule; do not block automatically",
        )
    earlier = [a for a in accepted if a[1] == ip and a[0] < start]
    if earlier:
        when, _, user = max(earlier, key=lambda a: a[0])
        return (
            ATTEMPT, "Medium",
            f"threshold reached; no login in or after the alert window (earlier login for '{user}' at {when:%H:%M:%S} before the window)",
            "block the source, keep watching for a success from it (playbook section 3)",
        )
    return (
        ATTEMPT, "Medium",
        "threshold reached and no successful login from this source",
        "block the source, keep watching for a success from it (playbook section 3)",
    )


def main(path=LOG_PATH, known_ips=(), expect_alert=True):
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    failures, _ = parse_events(lines)
    accepted = parse_accepted(lines)

    print("=== Blue Team SOC Lab - offline detection replay ===")
    print("Rule logic: >= 5 failed SSH logins / source IP / 5 min (T1110)")
    print(f"Input: {Path(path).name} ({len(lines)} lines)\n")

    alerts = 0
    for ip, events in sorted(failures.items()):
        events.sort()
        verdict, severity, reason, action = classify(events, accepted, known_ips, ip)
        hit = first_alert(events)
        if not hit:
            print(f"[ok]    {ip}: {reason}")
            continue
        alerts += 1
        start, fired_at, users = hit
        print(f"[ALERT] SSH brute force from {ip}")
        print(f"        {len(events)} failed logins, users tried: {', '.join(sorted(set(users)))}")
        print(f"        first failure {start:%H:%M:%S}, threshold reached {fired_at:%H:%M:%S}")
        print("        MITRE ATT&CK T1110 - live equivalent: Wazuh rule 100002 (level 10)")
        print(f"        Verdict: {verdict} (severity {severity}) - {reason}")
        print(f"        Next:    {action}")

    if alerts and expect_alert:
        print(f"\nResult: {alerts} alert(s) fired, as expected. Demo OK.")
        return 0
    if not alerts and not expect_alert:
        print("\nResult: no alert fired, as expected. Demo OK.")
        return 0
    print(f"\nResult: {alerts} alert(s) fired, expected {'some' if expect_alert else 'none'}. Demo FAILED.")
    return 1


if __name__ == "__main__":
    args = sys.argv[1:]
    known = ()
    expect_alert = "--expect-no-alert" not in args
    args = [a for a in args if a != "--expect-no-alert"]
    if "--known" in args:
        index = args.index("--known")
        known = tuple(args[index + 1].split(","))
        del args[index:index + 2]
    sys.exit(main(args[0] if args else LOG_PATH, known, expect_alert))
