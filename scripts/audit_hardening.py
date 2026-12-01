#!/usr/bin/env python3
"""Automated Linux Security Baseline Audit (aligned with CIS Controls)."""

import os
import stat
import subprocess
from datetime import datetime, timezone


def check_ssh_config(path="/etc/ssh/sshd_config"):
    results = []
    if not os.path.exists(path):
        return [("SSH config file present", False, f"{path} not found")]

    with open(path, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]

    config_map = {}
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) == 2:
            config_map[parts[0].lower()] = parts[1].lower()

    root_login = config_map.get("permitrootlogin", "not set")
    results.append(("CIS 5.2.10 - PermitRootLogin disabled", root_login == "no", f"current={root_login}"))

    pass_auth = config_map.get("passwordauthentication", "not set")
    results.append(("CIS 5.2.12 - PasswordAuthentication disabled", pass_auth == "no", f"current={pass_auth}"))

    max_tries = config_map.get("maxauthtries", "not set")
    passed_tries = max_tries.isdigit() and int(max_tries) <= 4
    results.append(("CIS 5.2.7 - MaxAuthTries <= 4", passed_tries, f"current={max_tries}"))

    return results


def check_sensitive_permissions():
    targets = [("/etc/passwd", 0o644), ("/etc/shadow", 0o640)]
    results = []
    for filepath, max_mode in targets:
        if os.path.exists(filepath):
            mode = stat.S_IMODE(os.stat(filepath).st_mode)
            results.append((f"Permissions on {filepath} (<= {oct(max_mode)})", mode <= max_mode, f"current={oct(mode)}"))
    return results


def check_firewall():
    try:
        res = subprocess.run(["ufw", "status"], capture_output=True, text=True, check=False)
        active = "Status: active" in res.stdout
        detail = res.stdout.splitlines()[0] if res.stdout else "ufw inactive"
        return [("Host Firewall (UFW) enabled", active, detail)]
    except FileNotFoundError:
        return [("Host Firewall (UFW) installed", False, "ufw binary not found in container")]


def main():
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"=== Linux Hardening Audit Report | {timestamp} ===")
    checks = check_ssh_config() + check_sensitive_permissions() + check_firewall()

    for control, passed, detail in checks:
        status = "[PASS]" if passed else "[WARN]"
        print(f"{status} {control} ({detail})")


if __name__ == "__main__":
    main()
