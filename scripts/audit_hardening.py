#!/usr/bin/env python3
"""Automated Linux Security Baseline Audit.

Two check labels carry a CIS *Benchmark* recommendation number (not a CIS
Control). The numbers are those of the CIS Debian Linux 8 Benchmark v2.0.2 and
differ in other benchmarks and versions.

Usage:
    python3 scripts/audit_hardening.py
    python3 scripts/audit_hardening.py --ssh-config /etc/ssh/sshd_config
    python3 scripts/audit_hardening.py --json

Exit code: 0 when every check passes, 1 when any check warns/fails.
"""

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
from datetime import datetime, timezone

# (control name, passed, detail)
CheckResult = tuple[str, bool, str]

# Single source of truth for SSH controls: the normal path and the
# unreadable-config path both build from this list, so adding a control
# can never leave the fail-closed path stale.
SSH_CONTROLS = [
    "PermitRootLogin disabled (CIS Debian 8 v2.0.2: 5.2.10)",
    "PasswordAuthentication disabled",
    "MaxAuthTries <= 4 (CIS Debian 8 v2.0.2: 5.2.7)",
]


def check_ssh_config(path: str = "/etc/ssh/sshd_config") -> list[CheckResult]:
    results = []
    if not os.path.exists(path):
        return [("SSH config file present", False, f"{path} not found")]

    try:
        with open(path, "r", encoding="utf-8") as f:
            raw_lines = [line.strip() for line in f if line.strip()]
    except PermissionError:
        # Fedora ships sshd_config as root-only (600). Report it as a
        # warning with the fix, never crash the whole audit.
        detail = f"not verified: permission denied reading {path}; re-run with sudo"
        return [(name, False, detail) for name in SSH_CONTROLS]

    # Settings after a `Match` block apply only to that block, so they
    # must not be treated as global defaults.
    config_map = {}
    in_match_block = False
    for line in raw_lines:
        if line.startswith("#"):
            continue
        lower = line.lower()
        if lower.startswith("match "):
            in_match_block = True
            continue
        if in_match_block:
            continue
        # `Include` files are not expanded here; flag it instead of
        # silently reporting the main file as the whole config.
        if lower.startswith("include "):
            results.append(
                ("SSH Include directive noted", True, "included files not expanded")
            )
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            config_map[parts[0].lower()] = parts[1].lower()

    root_login = config_map.get("permitrootlogin", "not set")
    # "prohibit-password" is also secure: root login only with a key.
    root_ok = root_login in ("no", "prohibit-password")
    results.append(
        (SSH_CONTROLS[0], root_ok, f"current={root_login}")
    )

    pass_auth = config_map.get("passwordauthentication", "not set")
    results.append(
        (
            SSH_CONTROLS[1],
            pass_auth == "no",
            f"current={pass_auth}",
        )
    )

    max_tries = config_map.get("maxauthtries", "not set")
    passed_tries = max_tries.isdigit() and int(max_tries) <= 4
    results.append(
        (SSH_CONTROLS[2], passed_tries, f"current={max_tries}")
    )

    return results


def check_sensitive_permissions(
    targets: list[tuple[str, int]] | None = None,
) -> list[CheckResult]:
    if targets is None:
        targets = [("/etc/passwd", 0o644), ("/etc/shadow", 0o640)]
    results = []
    for filepath, max_mode in targets:
        if not os.path.exists(filepath):
            results.append(
                (f"Permissions on {filepath}", False, "file not found")
            )
            continue
        mode = stat.S_IMODE(os.stat(filepath).st_mode)
        # Bitwise check: fail only if a permission bit outside the
        # allowed mask is set (e.g. 0o666 on a 0o644 file).
        passed = (mode & ~max_mode) == 0
        results.append(
            (
                f"Permissions on {filepath} (<= {oct(max_mode)})",
                passed,
                f"current={oct(mode)}",
            )
        )
    return results


def check_firewall() -> list[CheckResult]:
    # Ubuntu/Debian: UFW. Fedora/RHEL: firewalld.
    if shutil.which("ufw"):
        try:
            res = subprocess.run(
                ["ufw", "status"], capture_output=True, text=True,
                check=False, timeout=5,
            )
            active = "Status: active" in res.stdout
            detail = res.stdout.splitlines()[0] if res.stdout else "ufw inactive"
            return [("Host Firewall (UFW) enabled", active, detail)]
        except subprocess.TimeoutExpired:
            return [("Host Firewall (UFW) enabled", False, "ufw status timed out")]

    if shutil.which("firewall-cmd"):
        try:
            res = subprocess.run(
                ["firewall-cmd", "--state"], capture_output=True, text=True,
                check=False, timeout=5,
            )
            state = (res.stdout or res.stderr).strip()
            return [("Host Firewall (firewalld) enabled", state == "running",
                     f"state={state or 'unknown'}")]
        except subprocess.TimeoutExpired:
            return [("Host Firewall (firewalld) enabled", False,
                     "firewall-cmd timed out")]

    return [("Host Firewall enabled", False,
             "neither ufw nor firewall-cmd found")]


def main() -> int:
    parser = argparse.ArgumentParser(description="Linux hardening baseline audit")
    parser.add_argument(
        "--ssh-config", default="/etc/ssh/sshd_config", help="Path to sshd_config"
    )
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    args = parser.parse_args()

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    checks = (
        check_ssh_config(args.ssh_config)
        + check_sensitive_permissions()
        + check_firewall()
    )

    passed = sum(1 for _, ok, _ in checks if ok)
    failed = len(checks) - passed

    if args.json:
        print(
            json.dumps(
                {
                    "timestamp": timestamp,
                    "passed": passed,
                    "failed": failed,
                    "checks": [
                        {"control": c, "passed": ok, "detail": d}
                        for c, ok, d in checks
                    ],
                },
                indent=2,
            )
        )
    else:
        print(f"=== Linux Hardening Audit Report | {timestamp} ===")
        for control, ok, detail in checks:
            status = "[PASS]" if ok else "[WARN]"
            print(f"{status} {control} ({detail})")
        print(f"Summary: {passed} PASS / {failed} WARN out of {len(checks)} checks")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
