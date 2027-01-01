"""Unit tests for scripts/audit_hardening.py (stdlib unittest, no dependencies)."""

import importlib.util
import os
import pathlib
import stat
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "audit_hardening.py"
spec = importlib.util.spec_from_file_location("audit_hardening", SCRIPT)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def write_config(text: str) -> str:
    fd, path = tempfile.mkstemp()
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return path


class TestSshConfig(unittest.TestCase):
    def test_hardened_config_passes(self):
        path = write_config(
            "PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\n"
        )
        try:
            results = audit.check_ssh_config(path)
            self.assertTrue(all(ok for _, ok, _ in results), results)
        finally:
            os.unlink(path)

    def test_prohibit_password_passes(self):
        path = write_config(
            "PermitRootLogin prohibit-password\n"
            "PasswordAuthentication no\nMaxAuthTries 4\n"
        )
        try:
            results = dict((name, ok) for name, ok, _ in audit.check_ssh_config(path))
            self.assertTrue(results["PermitRootLogin disabled (CIS Debian 8 v2.0.2: 5.2.10)"])
        finally:
            os.unlink(path)

    def test_insecure_config_warns(self):
        path = write_config(
            "PermitRootLogin yes\nPasswordAuthentication yes\nMaxAuthTries 10\n"
        )
        try:
            results = audit.check_ssh_config(path)
            self.assertFalse(any(ok for _, ok, _ in results), results)
        finally:
            os.unlink(path)

    def test_match_block_is_not_global(self):
        path = write_config(
            "PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\n"
            "Match User admin\n  PasswordAuthentication yes\n"
        )
        try:
            results = audit.check_ssh_config(path)
            self.assertTrue(all(ok for _, ok, _ in results), results)
        finally:
            os.unlink(path)

    def test_missing_config_warns(self):
        results = audit.check_ssh_config("/nonexistent/sshd_config")
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0][1])


class TestPermissions(unittest.TestCase):
    def test_permission_bitwise_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "shadow")
            pathlib.Path(target).write_text("x", encoding="utf-8")

            os.chmod(target, 0o640)
            ok_results = audit.check_sensitive_permissions([(target, 0o640)])
            self.assertTrue(ok_results[0][1], ok_results)

            os.chmod(target, 0o666)
            bad_results = audit.check_sensitive_permissions([(target, 0o640)])
            self.assertFalse(bad_results[0][1], bad_results)

    def test_missing_file_warns(self):
        results = audit.check_sensitive_permissions([("/nonexistent/shadow", 0o640)])
        self.assertFalse(results[0][1])



class TestFirewall(unittest.TestCase):
    def test_firewalld_running_passes(self):
        import subprocess
        from unittest.mock import patch

        def fake_which(name):
            return "/usr/bin/firewall-cmd" if name == "firewall-cmd" else None

        completed = subprocess.CompletedProcess(
            args=["firewall-cmd", "--state"], returncode=0,
            stdout="running\n", stderr="",
        )
        with patch.object(audit.shutil, "which", side_effect=fake_which), \
             patch.object(audit.subprocess, "run", return_value=completed):
            results = audit.check_firewall()
        self.assertTrue(results[0][1], results)
        self.assertIn("firewalld", results[0][0])


class TestSshConfigPermission(unittest.TestCase):
    def test_permission_denied_warns_instead_of_crashing(self):
        # Fedora sshd_config is root-only; a non-root run must warn.
        import unittest.mock as mock

        with mock.patch("os.path.exists", return_value=True), mock.patch(
            "builtins.open", side_effect=PermissionError("denied")
        ):
            results = audit.check_ssh_config("/etc/ssh/sshd_config")
        # Fail closed: every SSH control is not verified, none passes.
        self.assertEqual(len(results), 3)
        self.assertTrue(all(not passed for _, passed, _ in results))
        self.assertTrue(all("sudo" in detail for _, _, detail in results))


if __name__ == "__main__":
    unittest.main()
