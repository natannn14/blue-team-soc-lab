#!/usr/bin/env python3
"""Offline replay of the SSH brute-force detection (MITRE ATT&CK T1110).

Reads the sample auth log, applies the same logic as the Sigma rule in
detections/sigma-ssh-bruteforce.yml (>= 5 "Failed password" events from
one source IP inside 5 minutes) and prints the alert a SOC analyst
would triage.

This is an offline replay for a 1-command demo. It is NOT a live Wazuh
manager: the live validation (custom rule 100002, level 10, alert in
under 1 s) is documented in reports/phase4-siem-detection.md.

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
    r"sshd\[\d+\]: "
)
FAILED = re.compile(
    HEADER + r"Failed password for (?:invalid user )?(?P<user>.+) "
    r"from (?P<ip>\S+) port \d+ ssh2$"
)
ACCEPTED = re.compile(
    HEADER + r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?$"
)


def parse_events(lines):
    failures = defaultdict(list)
    successes = []
    for line in lines:
        match = FAILED.search(line)
        if match:
            stamp = datetime.strptime(
                f"{match['month']} {match['day']} {match['time']}", "%b %d %H:%M:%S"
            )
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


def main(path=LOG_PATH):
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    failures, successes = parse_events(lines)

    print("=== Blue Team SOC Lab - offline detection replay ===")
    print("Rule logic: >= 5 failed SSH logins / source IP / 5 min (T1110)")
    print(f"Input: {Path(path).name} ({len(lines)} lines)\n")

    alerts = 0
    for ip, events in sorted(failures.items()):
        events.sort()
        hit = first_alert(events)
        if not hit:
            print(f"[ok]    {ip}: {len(events)} failure(s), below threshold")
            continue
        alerts += 1
        start, fired_at, users = hit
        print(f"[ALERT] SSH brute force from {ip}")
        print(f"        {len(events)} failed logins, users tried: {', '.join(sorted(set(users)))}")
        print(f"        first failure {start:%H:%M:%S}, threshold reached {fired_at:%H:%M:%S}")
        print("        MITRE ATT&CK T1110 - live equivalent: Wazuh rule 100002 (level 10)")

    print()
    if successes:
        print(f"Triage: {len(successes)} successful login(s) in the log - investigate first.")
    else:
        print("Triage: no successful login after the failures - containment per playbook.")

    if alerts:
        print(f"\nResult: {alerts} alert(s) fired, as expected. Demo OK.")
        return 0
    print("\nResult: no alert fired. Demo FAILED.")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else LOG_PATH))
