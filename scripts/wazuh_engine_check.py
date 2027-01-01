#!/usr/bin/env python3
"""Load this repo's rules in a real Wazuh 4.14.11 analysisd and check wazuh-logtest output.

Exit codes prove nothing here: a missing if_matched_sid is only a WARNING, and
wazuh-logtest exits 0 when it cannot connect. Everything is decided from the output.

Usage: python3 scripts/wazuh_engine_check.py [--engine docker|podman] [--no-mutants]
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRYPOINT = ROOT / "tests" / "wazuh" / "entrypoint.sh"
RUNBOOK = ROOT / "docs" / "wazuh-logtest-40112-runbook.md"
# wazuh/wazuh-manager:4.14.11, pinned by digest.
IMAGE = ("docker.io/wazuh/wazuh-manager@sha256:"
         "5294323d7623bc9e20a80f89332a9c8553e21e99fb31a69a91377fa2dec013d2")
RULES_DIR = "/var/ossec/etc/rules"
STOCK_LOCAL_RULES = "local_rules.xml"  # shipped by the image, left as it is
# wazuh-db and analysisd ask for this many open files and log an ERROR if refused, as they
# did with the default container limit of a GitHub runner.
NOFILE = 458752

# Manifest: file name installed on the manager -> file in this repo.
# The 100002 file must load before 0280-attack_rules.xml, or stock 40112 does not remember
# its alerts. This is the name to install (docs/deploy-100002-load-order.md); the real
# server does not use it yet.
HOLDER = "0279-ssh-bruteforce.xml"  # the file that holds 100002
SERVER_RULES = {
    HOLDER: "detections/wazuh-ssh-bruteforce.xml",
    "soclab-live.xml": "lab/dashboard/soclab-live.xml",
}
# Both names were seen on the real server before the fix
# (evidence/phase6-wazuh-logtest-40112.txt). That the server's content equals the repo's is
# assumed: the full files were not reported.
OLD_HOLDER = "ssh-bruteforce.xml"
BEFORE_FIX_RULES = {
    OLD_HOLDER: "detections/wazuh-ssh-bruteforce.xml",
    "soclab-live.xml": "lab/dashboard/soclab-live.xml",
}
# 100005 is not deployed anywhere, so this name is the repo's and only loading is checked.
EXERCISE_RULES = {
    "wazuh-ssh-bruteforce-then-success.xml": "detections/wazuh-ssh-bruteforce-then-success.xml",
}
CONTROL_WITHOUT = HOLDER  # M6

LEVELS = {"5710": 5, "5712": 10, "5715": 3, "5760": 5, "5763": 10, "40112": 12,
          "100002": 10, "100003": 5, "100004": 10}

LOG_PROBLEM = re.compile(r"\b(WARNING|ERROR|CRITICAL)\b")
CLIENT_PROBLEM = re.compile(r"Wazuh-logtest error|WARNING|ERROR|CRITICAL|New session was created", re.I)
EVENT_START = "**Phase 1: Completed pre-decoding."


def expect(*ids):
    return [(rule, LEVELS[rule]) for rule in ids]


def runbook_lines(case):
    text = RUNBOOK.read_text(encoding="utf-8")
    block = re.search(rf"```bash\n# case {case}: .*?```", text, re.S).group(0)
    return [line for line in block.splitlines() if " sshd[" in line]


def sshd(second, message):
    return f"Dec  1 04:00:{second:02d} ubuntu sshd[1234]: {message}"


def failed(user, ip, port):
    return f"Failed password for {user} from {ip} port {port} ssh2"


def accepted(ip, port):
    return f"Accepted password for deploy from {ip} port {port} ssh2"


def before_fix_cases():
    """Observed on the real server on 2026-12-31, with the old file name."""
    return [
        ("M1", runbook_lines("M1"), expect(*["5760"] * 4, "100002", "5715")),
        ("S1", runbook_lines("S1"), expect(*["5710"] * 7, "5712", "40112")),
        ("M5", runbook_lines("M5"), expect(*["5760"] * 4, "100002", *["5760"] * 3, "5715")),
    ]


def sshd_session(lines):
    """The same lines as newer OpenSSH names the process."""
    return [line.replace(" sshd[", " sshd-session[") for line in lines]


def server_cases():
    """(name, input lines, expected (rule id, level) per line), with the fix."""
    ip = "203.0.113.45"
    five = [sshd(i, failed("deploy", ip, 40000 + i)) for i in range(5)]
    twelve = [sshd(i, failed("deploy", ip, 40000 + i)) for i in range(12)]
    n1 = five[:4] + [sshd(9, accepted(ip, 40009))]
    n2 = [sshd(i, failed("deploy", f"198.51.100.{10 + i}", 41000 + i)) for i in range(5)]
    n2.append(sshd(9, accepted("198.51.100.10", 41009)))
    n3 = [sshd(i, failed(f"invalid user guest{i}", ip, 42000 + i)) for i in range(5)]
    n4 = five + [sshd(9, accepted("198.51.100.7", 40009))]
    l1 = [sshd(i, failed("invalid user lab-demo", "203.0.113.9", 43000 + i)) for i in range(5)]
    return [
        # Expected after the fix; not yet run on the real server. In M1 and M5 the last
        # line was 5715 before it (before_fix_cases).
        ("M1", runbook_lines("M1"), expect(*["5760"] * 4, "100002", "40112")),
        ("S1", runbook_lines("S1"), expect(*["5710"] * 7, "5712", "40112")),
        ("M5", runbook_lines("M5"), expect(*["5760"] * 4, "100002", *["5760"] * 3, "40112")),
        # The stock decoder takes sshd-session too. Not seen from a live host.
        ("M1-sshd-session", sshd_session(runbook_lines("M1")),
         expect(*["5760"] * 4, "100002", "40112")),
        # 100002 fires every five failures; stock 5763 still does not fire.
        ("F12-twelve-failures", twelve + [sshd(19, accepted(ip, 40019))],
         expect(*(["5760"] * 4 + ["100002"]) * 2, "5760", "5760", "40112")),
        # Benign or out of scope: no compromise alert.
        ("N1-four-failures", n1, expect(*["5760"] * 4, "5715")),
        ("N2-five-sources", n2, expect(*["5760"] * 5, "5715")),
        ("N3-unknown-users", n3, expect(*["5710"] * 5)),
        ("N4-success-from-another-address", n4, expect(*["5760"] * 4, "100002", "5715")),
        # Live demo rules, as lab/dashboard/install.sh expects them.
        ("L1-demo-users", l1, expect(*["100003"] * 4, "100004")),
    ]


def control_cases():
    # The M5 lines without 100002. Never run on the real server: this is what the
    # engine returned when the case was first run with no expectation (2027-01-01 UTC).
    return [("M6", runbook_lines("M5"), expect(*["5760"] * 7, "5763", "40112"))]


def parse_logtest(output):
    """[(full event, rule id or None, level or None)] from wazuh-logtest output."""
    events = []
    for block in output.split(EVENT_START)[1:]:
        event = re.search(r"^\tfull event: '(.*)'$", block, re.M)
        _, found, phase3 = block.partition("**Phase 3: Completed filtering (rules).")
        rule = re.search(r"^\tid: '(\d+)'$", phase3, re.M) if found else None
        level = re.search(r"^\tlevel: '(\d+)'$", phase3, re.M) if found else None
        events.append((event.group(1) if event else None,
                       rule.group(1) if rule else None,
                       int(level.group(1)) if level else None))
    return events


def case_findings(name, lines, expected, returncode, output):
    """[(kind, detail)] for one logtest session: every line must give its (rule, level)."""
    findings = []
    if returncode != 0:
        findings.append(("infrastructure", f"{name}: wazuh-logtest exited {returncode}"))
    if "error when connecting with wazuh-analysisd" in output:
        findings.append(("infrastructure", f"{name}: wazuh-logtest could not connect"))
    for line in output.splitlines():
        if CLIENT_PROBLEM.search(line) and "full event:" not in line and "description:" not in line:
            findings.append(("load-warning", f"{name}: {line.strip()}"))
    events = parse_logtest(output)
    if not events:
        return findings + [("infrastructure", f"{name}: no results")]
    if len(events) != len(lines):
        findings.append(("infrastructure", f"{name}: {len(events)} results for {len(lines)} lines"))
    for number, (line, (event, rule, level)) in enumerate(zip(lines, events), 1):
        if event != line:
            findings.append(("infrastructure", f"{name} line {number}: result is for another event"))
        elif rule is None or level is None:
            findings.append(("mismatch", f"{name} line {number}: no rule result"))
        elif (rule, level) != expected[number - 1]:
            want_rule, want_level = expected[number - 1]
            findings.append(("mismatch", f"{name} line {number}: expected {want_rule}/{want_level}, "
                                         f"got {rule}/{level}"))
    return findings


def log_findings(log):
    """[(kind, line)] for every problem line of the engine's output."""
    return [("load-warning" if "WARNING" in line else "load-error", line.strip())
            for line in log.splitlines() if LOG_PROBLEM.search(line)]


class Manager:
    """One throwaway manager with the given rule files. No network, no published ports."""

    def __init__(self, engine, files):
        self.engine = engine
        self.files = files
        self.name = f"wazuh-ci-{uuid.uuid4().hex[:12]}"

    def run(self, *args, stdin=None, timeout=90):
        done = subprocess.run([self.engine, *args], input=stdin, capture_output=True,
                              text=True, timeout=timeout, errors="replace")
        return done.returncode, done.stdout + done.stderr

    def check(self, *args, **kwargs):
        code, output = self.run(*args, **kwargs)
        if code != 0:
            raise RuntimeError(f"{self.engine} {args[0]} failed ({code}): {output.strip()[-2000:]}")
        return output

    def __enter__(self):
        self.check("create", "--name", self.name, "--network", "none",
                   "--ulimit", f"nofile={NOFILE}:{NOFILE}", "--entrypoint", "bash",
                   IMAGE, "/ci-entrypoint.sh", timeout=600)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rules = Path(tmp) / "config" / "etc" / "rules"
                rules.mkdir(parents=True)
                for name, text in self.files.items():
                    (rules / name).write_text(text, encoding="utf-8")
                    (rules / name).chmod(0o644)
                self.check("cp", str(Path(tmp) / "config"), f"{self.name}:/wazuh-config-mount")
            self.check("cp", str(ENTRYPOINT), f"{self.name}:/ci-entrypoint.sh")
            self.check("start", self.name)
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        self.run("rm", "--force", "--volumes", self.name)

    def log(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "ossec.log"
            code, _ = self.run("cp", f"{self.name}:/var/ossec/logs/ossec.log", str(target))
            text = target.read_text(encoding="utf-8", errors="replace") if code == 0 else ""
        return text

    def logtest(self, lines):
        return self.run("exec", "-i", self.name, "/var/ossec/bin/wazuh-logtest",
                        stdin="".join(line + "\n" for line in lines))

    def wait_ready(self, timeout=120):
        """True once analysisd has started logtest, False if the container stopped."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            running = self.check("inspect", "--format", "{{.State.Running}}", self.name).strip()
            if running != "true":
                return False
            if "Logtest started" in self.log():
                code, _ = self.run("exec", self.name, "test", "-S", "/var/ossec/queue/sockets/logtest")
                if code == 0:
                    return True
            time.sleep(1)
        raise RuntimeError(f"manager not ready after {timeout} s:\n{self.log()[-2000:]}")


def check_manager(engine, files, cases, show=False):
    """The one checker, used for the real rules and for every mutant. Returns findings."""
    try:
        with Manager(engine, files) as manager:
            if not manager.wait_ready():
                problems = log_findings(manager.log())
                if problems:
                    return problems
                _, output = manager.run("logs", manager.name)
                return [("infrastructure", f"manager stopped: {output.strip()[-2000:]}")]
            findings = []

            installed = set(manager.check("exec", manager.name, "ls", RULES_DIR).split())
            if installed != set(files) | {STOCK_LOCAL_RULES}:
                findings.append(("infrastructure", f"rule files on the manager: {sorted(installed)}"))

            probe = [sshd(0, failed("deploy", "192.0.2.1", 39000))]
            findings += case_findings("ready-probe", probe, expect("5760"), *manager.logtest(probe))

            for name, lines, expected in cases:
                code, output = manager.logtest(lines)  # a new process is a new session
                findings += case_findings(name, lines, expected, code, output)
                if show:
                    sequence = " ".join(f"{rule}/{level}" for _, rule, level in parse_logtest(output))
                    print(f"  {name}: {sequence}")

            log = manager.log()
            enabled = re.search(r"Total rules enabled: '(\d+)'", log)
            if not enabled:
                findings.append(("infrastructure", "the log does not say how many rules were loaded"))
            elif show:
                print(f"  rules enabled: {enabled.group(1)}")
            findings += log_findings(log)
            code, output = manager.run("exec", manager.name, "/var/ossec/bin/wazuh-analysisd", "-t")
            if code != 0:
                findings.append(("load-error", f"analysisd -t exited {code}"))
            findings += log_findings(output)
            return findings
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        return [("infrastructure", str(error))]


def repo_files(manifest):
    return {name: (ROOT / source).read_text(encoding="utf-8") for name, source in manifest.items()}


def edit(old, new):
    def apply(files):
        text = files[HOLDER]
        if text.count(old) != 1:
            raise ValueError(f"mutant text {old!r} is not unique in the 100002 rule file")
        return {**files, HOLDER: text.replace(old, new)}
    return apply


def drop(files):
    return {name: text for name, text in files.items() if name != HOLDER}


def old_name(files):
    return {(OLD_HOLDER if name == HOLDER else name): text for name, text in files.items()}


def leftover(files):
    return {**files, OLD_HOLDER: files[HOLDER]}


# (name, change, (finding kind, text the finding must contain))
MUTANTS = [
    ("nonexistent if_matched_sid",
     edit("<if_matched_sid>5760<", "<if_matched_sid>99999<"), ("load-warning", "99999")),
    ("frequency raised",
     edit('frequency="5"', 'frequency="6"'), ("mismatch", "M1 line 5: expected 100002/10, got 5760/5")),
    ("wrong rule ID",
     edit('id="100002"', 'id="100012"'), ("mismatch", "M1 line 5: expected 100002/10, got 100012/10")),
    ("level changed",
     edit('level="10"', 'level="11"'), ("mismatch", "M1 line 5: expected 100002/10, got 100002/11")),
    ("same_source_ip removed",
     edit("<same_source_ip />", ""), ("mismatch", "N2-five-sources line 5: expected 5760/5, got 100002/10")),
    ("rule file not loaded", drop, ("mismatch", "M1 line 5: expected 100002/10, got 5760/5")),
    ("malformed XML", edit("</rule>", ""), ("load-error", HOLDER)),
    ("authentication_failures group removed",
     edit("<group>authentication_failures,</group>", ""),
     ("mismatch", "M1 line 6: expected 40112/12, got 5715/3")),
    ("old file name restored, M1", old_name, ("mismatch", "M1 line 6: expected 40112/12, got 5715/3")),
    ("old file name restored, M5", old_name, ("mismatch", "M5 line 9: expected 40112/12, got 5715/3")),
    ("old file left beside the new one", leftover, ("load-warning", "'100002' is duplicated")),
]


def caught(findings, expected):
    """A mutant counts only if the expected reason is there and nothing broke around it."""
    kind, text = expected
    if any(found == "infrastructure" for found, _ in findings):
        return False
    return any(found == kind and text in detail for found, detail in findings)


def report(findings):
    for kind, detail in findings:
        print(f"    [{kind}] {detail}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--engine", default=os.environ.get("CONTAINER_ENGINE")
                        or shutil.which("docker") or shutil.which("podman"))
    parser.add_argument("--no-mutants", action="store_true", help="skip the broken-rule controls")
    args = parser.parse_args(argv)
    if not args.engine:
        print("neither docker nor podman was found")
        return 1

    server = repo_files(SERVER_RULES)
    profiles = [
        ("stock image, no custom rules", {}, []),
        ("before the fix: old file name, as observed on the server",
         repo_files(BEFORE_FIX_RULES), before_fix_cases()),
        ("server rules, with the fix", server, server_cases()),
        ("control without 100002",
         {name: text for name, text in server.items() if name != CONTROL_WITHOUT}, control_cases()),
        ("server rules plus exercise 100005 (load only)",
         {**server, **repo_files(EXERCISE_RULES)}, []),
    ]
    failed_checks = 0
    print(f"image: {IMAGE}")
    for name, files, cases in profiles:
        started = time.monotonic()
        print(f"== {name}: {sorted(files)}")
        findings = check_manager(args.engine, files, cases, show=True)
        report(findings)
        failed_checks += bool(findings)
        print(f"  {'FAIL' if findings else 'OK'} ({time.monotonic() - started:.0f} s)")

    for name, change, expected in [] if args.no_mutants else MUTANTS:
        started = time.monotonic()
        findings = check_manager(args.engine, change(server), server_cases())
        ok = caught(findings, expected)
        failed_checks += not ok
        print(f"== mutant: {name}: {'caught' if ok else 'NOT CAUGHT'} ({time.monotonic() - started:.0f} s)")
        kind, text = expected
        if ok:
            reason = next(detail for found, detail in findings if found == kind and text in detail)
            print(f"    [{kind}] {reason}")
        else:
            print(f"    wanted [{kind}] containing {text!r}; got:")
            report(findings)

    print(f"{failed_checks} failed check(s)")
    return 1 if failed_checks else 0


if __name__ == "__main__":
    sys.exit(main())
