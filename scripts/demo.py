#!/usr/bin/env python3
"""Offline replay of the SSH brute-force detection (MITRE ATT&CK T1110).

Reads an auth log (the sample by default), applies the same logic as the Sigma rule in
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
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import islice, takewhile
from pathlib import Path

THRESHOLD = 5
WINDOW = timedelta(minutes=5)
LOG_PATH = Path(__file__).resolve().parent.parent / "evidence" / "sample-auth.log"

# The username is attacker-controlled and may contain spaces, "from <ip>" or
# "Accepted ...". HEADER is anchored to the start of the line and the message
# patterns must match the whole message, so only the text sshd itself writes
# decides the event type and IP.
HEADER = re.compile(
    r"^(?:(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?P<fraction>\.\d+)?"
    r"(?P<zone>Z|[+-]\d{2}:?\d{2})?"
    r"|(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}))"
    r"\s+\S+\s+(?P<program>sshd(?:-session|-auth)?)\[\d+\]: (?P<message>.*)$"
)
FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>.+) from (?P<ip>\S+) port \d+ ssh2"
)
ACCEPTED = re.compile(
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?"
)
# rsyslog collapses identical messages. The six-digit cap keeps a crafted count
# from filling the memory; a larger one is reported as not understood.
REPEATED = re.compile(r"message repeated (?P<count>\d{1,6}) times: \[ ?(?P<message>.*)\]")


@dataclass
class Log:
    failures: dict = field(default_factory=lambda: defaultdict(list))  # ip -> [(time, user)]
    accepted: list = field(default_factory=list)  # [(time, ip, user)]
    unread: list = field(default_factory=list)  # sshd messages seen, not evaluated
    lines: int = 0
    understood: int = 0  # lines with a failed or accepted login
    has_year: bool = False  # ISO 8601 timestamps were found
    utc: bool = False  # times were converted to UTC


def clean(text):
    """Make log text printable: no terminal escapes, no invisible direction marks."""
    return "".join(c if c.isprintable() else "?" for c in text)


def split_lines(text):
    # Not str.splitlines(): it also breaks on \r, \x0c or U+2028, which would let
    # a username start a new, forged log line.
    lines = text.split("\n")
    if lines and not lines[-1]:
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


def _iso_time(match):
    """Return (local time, UTC offset or None) of an ISO 8601 header."""
    local = datetime.strptime(match["iso"], "%Y-%m-%dT%H:%M:%S")
    if match["fraction"]:
        local = local.replace(microsecond=int(match["fraction"][1:7].ljust(6, "0")))
    zone = match["zone"]
    if not zone:
        return local, None
    if zone == "Z":
        return local, timedelta(0)
    hours, minutes = int(zone[1:3]), int(zone[-2:])
    if hours > 14 or minutes > 59:  # no such offset; the line is counted as not evaluated
        raise ValueError("invalid UTC offset")
    offset = timedelta(hours=hours, minutes=minutes)
    return local, -offset if zone[0] == "-" else offset


def scan(lines):
    """Read every line once and sort it into understood, unread or not sshd."""
    log = Log()
    # Traditional syslog has no year and no time zone. Both are borrowed from the
    # ISO lines of the same log, if any. The default year is a leap year.
    year, month, offset = 2000, None, None
    for match in map(HEADER.match, lines):
        if match and match["iso"]:
            try:
                local, offset = _iso_time(match)
            except ValueError:
                continue
            year, month = local.year, local.month
            break

    for line in lines:
        log.lines += 1
        match = HEADER.match(line)
        if not match:
            continue
        message, count = match["message"], 1
        repeated = REPEATED.fullmatch(message)
        if repeated:
            message, count = repeated["message"], int(repeated["count"])
        failed = FAILED.fullmatch(message)
        event = failed or ACCEPTED.fullmatch(message)
        if not event or match["program"] == "sshd-auth":
            log.unread.append(match["message"])
            continue
        try:
            if match["iso"]:
                local, line_offset = _iso_time(match)
                log.has_year = True
                if line_offset is not None:
                    offset = line_offset
                year, month = local.year, local.month
            else:
                parsed = datetime.strptime(
                    f"2000 {match['month']} {match['day']} {match['time']}", "%Y %b %d %H:%M:%S"
                )
                line_offset = offset
                # A jump of more than six months means the log crossed New Year
                # (forwards, or backwards when a newer file was pasted first).
                if month and parsed.month - month < -6:
                    year += 1
                elif month and parsed.month - month > 6:
                    year -= 1
                month = parsed.month
                try:
                    local = parsed.replace(year=year)
                except ValueError:  # Feb 29 carried into a common year
                    local = parsed.replace(year=year, month=3, day=1)
            stamp = local - (line_offset or timedelta(0))
        except (ValueError, OverflowError):  # impossible date, offset or year
            log.unread.append(match["message"])
            continue
        if line_offset is not None:
            log.utc = True
        log.understood += 1
        if failed:
            log.failures[event["ip"]].extend([(stamp, event["user"])] * count)
        else:
            log.accepted.extend([(stamp, event["ip"], event["user"])] * count)
    return log


def parse_events(lines):
    log = scan(lines)
    return log.failures, [(ip, user) for _, ip, user in log.accepted]


def first_alert(events):
    """Return (start, end, users) for the first window reaching THRESHOLD."""
    for start in range(len(events) - THRESHOLD + 1):
        first = events[start][0]
        last = events[start + THRESHOLD - 1][0]
        if last - first <= WINDOW:
            window = takewhile(lambda e: e[0] - first <= WINDOW, islice(events, start, None))
            return first, last, [user for _, user in window]
    return None


def parse_accepted(lines):
    """Return [(timestamp, ip, user)] for every successful sshd login."""
    return scan(lines).accepted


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
    lines = split_lines(Path(path).read_text(encoding="utf-8", errors="replace"))
    log = scan(lines)
    failures, accepted = log.failures, log.accepted

    print("=== Blue Team SOC Lab - offline detection replay ===")
    print("Rule logic: >= 5 failed SSH logins / source IP / 5 min (T1110)")
    print(f"Input: {clean(Path(path).name)} ({log.lines} lines)\n")
    if log.unread:
        invalid = sum(m.startswith("Invalid user ") for m in log.unread)
        print(f"sshd lines seen, not evaluated: {len(log.unread)} ({invalid} 'Invalid user')\n")
    if not log.understood:
        print("Result: COULD NOT EVALUATE - no SSH login line was understood.")
        print("This does not tell whether anyone tried to get in.")
        return 1

    alerts = 0
    for ip, events in sorted(failures.items()):
        events.sort()
        verdict, severity, reason, action = classify(events, accepted, known_ips, ip)
        hit = first_alert(events)
        if not hit:
            print(clean(f"[ok]    {ip}: {reason}"))
            continue
        alerts += 1
        start, fired_at, users = hit
        print(f"[ALERT] SSH brute force from {clean(ip)}")
        tried = clean(", ".join(sorted(set(users))))
        print(f"        {len(events)} failed logins, users tried: {tried}")
        print(f"        first failure {start:%H:%M:%S}, threshold reached {fired_at:%H:%M:%S}")
        print("        MITRE ATT&CK T1110 - live equivalent: Wazuh rule 100002 (level 10)")
        print(clean(f"        Verdict: {verdict} (severity {severity}) - {reason}"))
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
    sys.stdout.reconfigure(errors="replace")  # names a Windows console cannot encode
    args = sys.argv[1:]
    known = ()
    expect_alert = "--expect-no-alert" not in args
    args = [a for a in args if a != "--expect-no-alert"]
    if "--known" in args:
        index = args.index("--known")
        known = tuple(args[index + 1].split(","))
        del args[index:index + 2]
    sys.exit(main(args[0] if args else LOG_PATH, known, expect_alert))
