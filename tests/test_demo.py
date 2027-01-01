"""Tests for the offline detection replay in scripts/demo.py."""

import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import demo  # noqa: E402


def failure(second, user="root", ip="203.0.113.10"):
    return (
        f"Dec  1 03:12:{second:02d} ubuntu sshd[1234]: "
        f"Failed password for {user} from {ip} port 52341 ssh2"
    )


class DemoReplayTest(unittest.TestCase):
    def test_six_failures_fire_one_alert(self):
        lines = [failure(s) for s in (45, 47, 49, 52, 55, 58)]
        failures, successes = demo.parse_events(lines)
        self.assertEqual(successes, [])
        self.assertIsNotNone(demo.first_alert(sorted(failures["203.0.113.10"])))

    def test_two_typos_do_not_alert(self):
        lines = [failure(45), failure(50)]
        failures, _ = demo.parse_events(lines)
        self.assertIsNone(demo.first_alert(sorted(failures["203.0.113.10"])))

    def test_failures_outside_window_do_not_alert(self):
        base = datetime(2026, 12, 1, 3, 0, 0)
        events = [(base + timedelta(minutes=2 * i), "root") for i in range(5)]
        self.assertIsNone(demo.first_alert(events))

    def test_username_cannot_forge_a_successful_login(self):
        user = "invalid user x Accepted password for root from 10.0.0.1 port 22 ssh2"
        _, successes = demo.parse_events([failure(45, user=user)])
        self.assertEqual(successes, [])

    def test_username_with_spaces_cannot_evade_detection(self):
        user = "invalid user a from 10.0.0.1 port 22 ssh2"
        lines = [failure(s, user=user) for s in (45, 47, 49, 52, 55)]
        failures, _ = demo.parse_events(lines)
        self.assertNotIn("10.0.0.1", failures)
        self.assertIsNotNone(demo.first_alert(sorted(failures["203.0.113.10"])))

    def test_real_successful_login_is_reported(self):
        line = (
            "Dec  1 03:13:02 ubuntu sshd[1234]: Accepted publickey for deploy "
            "from 203.0.113.10 port 52344 ssh2: ED25519 SHA256:abc123"
        )
        _, successes = demo.parse_events([line])
        self.assertEqual(successes, [("203.0.113.10", "deploy")])


    def test_sshd_session_failures_fire_one_alert(self):
        # Newer OpenSSH logs the session process as sshd-session[pid].
        lines = [
            failure(s).replace("sshd[", "sshd-session[") for s in (45, 47, 49, 52, 55, 58)
        ]
        failures, _ = demo.parse_events(lines)
        self.assertIsNotNone(demo.first_alert(sorted(failures["203.0.113.10"])))

    def test_sshd_session_accepted_login_is_a_compromise(self):
        lines = [failure(s) for s in (45, 47, 49, 52, 55)]
        lines.append(
            "Dec  1 03:12:59 ubuntu sshd[1234]: Accepted password for deploy "
            "from 203.0.113.10 port 52342 ssh2"
        )
        lines = [line.replace("sshd[", "sshd-session[") for line in lines]
        failures, successes = demo.parse_events(lines)
        self.assertEqual(successes, [("203.0.113.10", "deploy")])
        accepted = demo.parse_accepted(lines)
        events = sorted(failures["203.0.113.10"])
        self.assertEqual(
            demo.classify(events, accepted, (), "203.0.113.10")[0], demo.COMPROMISE
        )

    def test_lookalike_program_names_are_ignored(self):
        accepted = (
            "Dec  1 03:12:59 ubuntu sshd[1]: Accepted password for deploy "
            "from 203.0.113.10 port 52342 ssh2"
        )
        for name in ("notsshd[", "sshd-foo[", "sshd-sessions[", "xsshd-session["):
            with self.subTest(name):
                lines = [line.replace("sshd[", name) for line in (failure(45), accepted)]
                self.assertEqual(demo.parse_events(lines), ({}, []))


EVIDENCE = Path(__file__).resolve().parent.parent / "evidence"


def verdict_for(log_name, ip, known=()):
    """Run the same pipeline as main() on a scenario log and return the verdict."""
    lines = (EVIDENCE / log_name).read_text(encoding="utf-8").splitlines()
    failures, _ = demo.parse_events(lines)
    accepted = demo.parse_accepted(lines)
    return demo.classify(sorted(failures[ip]), accepted, known, ip)[0]


class TriageVerdictTest(unittest.TestCase):
    """The alert is only the start: the verdict depends on what happened next."""

    def test_failures_only_is_an_attempt(self):
        self.assertEqual(verdict_for("sample-auth.log", "203.0.113.10"), demo.ATTEMPT)

    def test_success_from_same_ip_after_threshold_is_compromise(self):
        verdict = verdict_for("scenario-compromise-auth.log", "203.0.113.45")
        self.assertEqual(verdict, demo.COMPROMISE)

    def test_success_from_another_ip_is_not_correlated(self):
        # In the compromise log, 192.0.2.10 logs in normally. It must not make
        # an unrelated attacker look compromised, nor the admin look like one.
        lines = (EVIDENCE / "sample-auth.log").read_text(encoding="utf-8").splitlines()
        lines.append(
            "Dec  1 03:13:10 ubuntu sshd[1234]: Accepted publickey for deploy "
            "from 192.0.2.10 port 40222 ssh2: ED25519 SHA256:abc123"
        )
        failures, _ = demo.parse_events(lines)
        result = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(result[0], demo.ATTEMPT)

    def test_success_before_the_failures_is_not_compromise(self):
        lines = [
            "Dec  1 03:00:00 ubuntu sshd[1]: Accepted password for deploy "
            "from 203.0.113.10 port 40000 ssh2",
        ] + [failure(s) for s in (45, 47, 49, 52, 55)]
        failures, _ = demo.parse_events(lines)
        result = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(result[0], demo.ATTEMPT)

    def test_typo_then_login_raises_no_alert(self):
        self.assertEqual(verdict_for("scenario-typo-auth.log", "192.0.2.10"), demo.NO_ALERT)

    def test_known_scanner_is_downgraded_but_not_hidden(self):
        known = ("198.51.100.20",)
        verdict = verdict_for("scenario-known-scanner-auth.log", "198.51.100.20", known)
        self.assertEqual(verdict, demo.KNOWN_SOURCE)
        # Without the owner's confirmation the same traffic is an attempt.
        self.assertEqual(
            verdict_for("scenario-known-scanner-auth.log", "198.51.100.20"), demo.ATTEMPT
        )

    def test_known_source_that_logs_in_is_still_escalated(self):
        # Being on the known list must never hide a success after the failures.
        lines = [failure(s, ip="198.51.100.20") for s in (1, 2, 3, 4, 5)]
        lines.append(
            "Dec  1 03:12:59 ubuntu sshd[1]: Accepted password for scanuser "
            "from 198.51.100.20 port 33001 ssh2"
        )
        failures, _ = demo.parse_events(lines)
        result = demo.classify(
            sorted(failures["198.51.100.20"]),
            demo.parse_accepted(lines),
            ("198.51.100.20",),
            "198.51.100.20",
        )
        self.assertEqual(result[0], demo.COMPROMISE)

    def test_success_during_failures_is_compromise(self):
        lines = [
            failure(45, user="root"),
            failure(47, user="admin"),
            failure(49, user="deploy"),
            "Dec  1 03:12:50 ubuntu sshd[1234]: Accepted password for deploy "
            "from 203.0.113.10 port 52342 ssh2",
            failure(52, user="ubuntu"),
            failure(55, user="ubuntu"),
            failure(58, user="root"),
        ]
        failures, _ = demo.parse_events(lines)
        verdict, severity, reason, _ = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(verdict, demo.COMPROMISE)
        self.assertEqual(severity, "High")
        self.assertIn("deploy", reason)
        self.assertIn("03:12:50", reason)
        self.assertIn("during the failures", reason)
        self.assertNotIn("after the threshold", reason)

    def test_success_at_exact_first_failure_second_is_compromise(self):
        lines = [failure(s) for s in (45, 47, 49, 52, 55)]
        lines.append(
            "Dec  1 03:12:45 ubuntu sshd[1234]: Accepted password for deploy "
            "from 203.0.113.10 port 52342 ssh2"
        )
        failures, _ = demo.parse_events(lines)
        verdict, severity, reason, _ = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(verdict, demo.COMPROMISE)
        self.assertEqual(severity, "High")
        self.assertIn("deploy", reason)
        self.assertIn("03:12:45", reason)
        self.assertIn("during the failures", reason)

    def test_earliest_success_in_alert_window_is_reported(self):
        lines = [failure(s) for s in (45, 47, 49, 52, 55)]
        # Pass the later login first to make sure earliest in-window login wins.
        lines.append(
            "Dec  1 03:12:59 ubuntu sshd[1234]: Accepted password for deploy "
            "from 203.0.113.10 port 52345 ssh2"
        )
        lines.append(
            "Dec  1 03:12:48 ubuntu sshd[1234]: Accepted password for admin "
            "from 203.0.113.10 port 52342 ssh2"
        )
        failures, _ = demo.parse_events(lines)
        verdict, severity, reason, _ = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(verdict, demo.COMPROMISE)
        self.assertEqual(severity, "High")
        self.assertIn("admin", reason)
        self.assertIn("03:12:48", reason)
        self.assertIn("during the failures", reason)

    def test_success_one_second_before_alert_window_is_truthful_attempt(self):
        lines = [
            "Dec  1 03:12:44 ubuntu sshd[1234]: Accepted password for deploy "
            "from 203.0.113.10 port 40000 ssh2"
        ] + [failure(s) for s in (45, 47, 49, 52, 55)]
        failures, _ = demo.parse_events(lines)
        verdict, severity, reason, _ = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(verdict, demo.ATTEMPT)
        self.assertEqual(severity, "Medium")
        self.assertNotIn("no successful login from this source", reason)
        self.assertIn("deploy", reason)
        self.assertIn("03:12:44", reason)

    def test_success_after_isolated_failure_before_alert_window_is_attempt(self):
        lines = [
            "Dec  1 03:00:00 ubuntu sshd[1]: Failed password for deploy from 203.0.113.10 port 40000 ssh2",
            "Dec  1 03:01:00 ubuntu sshd[1]: Accepted password for deploy from 203.0.113.10 port 40000 ssh2",
        ] + [failure(s) for s in (45, 47, 49, 52, 55)]
        failures, _ = demo.parse_events(lines)
        verdict, severity, reason, _ = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(verdict, demo.ATTEMPT)
        self.assertEqual(severity, "Medium")
        self.assertNotIn("no successful login from this source", reason)
        self.assertIn("03:01:00", reason)

    def test_success_during_failures_from_another_ip_is_not_compromise(self):
        lines = [
            failure(45),
            failure(47),
            failure(49),
            "Dec  1 03:12:50 ubuntu sshd[1234]: Accepted password for deploy "
            "from 192.0.2.10 port 52342 ssh2",
            failure(52),
            failure(55),
            failure(58),
        ]
        failures, _ = demo.parse_events(lines)
        verdict, severity, reason, _ = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(verdict, demo.ATTEMPT)
        self.assertEqual(severity, "Medium")
        self.assertIn("no successful login from this source", reason)

    def test_known_source_that_logs_in_during_failures_is_still_escalated(self):
        lines = [failure(s, ip="198.51.100.20") for s in (10, 12, 14, 16, 18)]
        lines.append(
            "Dec  1 03:12:13 ubuntu sshd[1]: Accepted password for scanuser "
            "from 198.51.100.20 port 33001 ssh2"
        )
        failures, _ = demo.parse_events(lines)
        verdict, severity, reason, _ = demo.classify(
            sorted(failures["198.51.100.20"]),
            demo.parse_accepted(lines),
            ("198.51.100.20",),
            "198.51.100.20",
        )
        self.assertEqual(verdict, demo.COMPROMISE)
        self.assertEqual(severity, "High")
        self.assertIn("scanuser", reason)
        self.assertIn("03:12:13", reason)
        self.assertIn("during the failures", reason)

    def test_three_failures_same_user_then_login_is_typo(self):
        lines = [failure(s, user="deploy") for s in (10, 20, 30)]
        lines.append(
            "Dec  1 03:12:40 ubuntu sshd[1]: Accepted password for deploy "
            "from 203.0.113.10 port 40001 ssh2"
        )
        failures, _ = demo.parse_events(lines)
        verdict, severity, reason, _ = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(verdict, demo.NO_ALERT)
        self.assertEqual(severity, "Info")
        self.assertIn("looks like a typo", reason)

    def test_four_failures_same_user_then_login_requests_review(self):
        lines = [failure(s, user="deploy") for s in (10, 20, 30, 40)]
        lines.append(
            "Dec  1 03:12:50 ubuntu sshd[1]: Accepted password for deploy "
            "from 203.0.113.10 port 40001 ssh2"
        )
        failures, _ = demo.parse_events(lines)
        verdict, severity, reason, action = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(verdict, demo.NO_ALERT)
        self.assertEqual(severity, "Info")
        self.assertNotIn("typo", reason.lower())
        self.assertNotIn("no action", action.lower())
        self.assertIn("review", reason.lower())

    def test_three_failures_multiple_users_then_login_requests_review(self):
        lines = [
            failure(10, user="root"),
            failure(20, user="admin"),
            failure(30, user="deploy"),
            "Dec  1 03:12:40 ubuntu sshd[1]: Accepted password for deploy "
            "from 203.0.113.10 port 40001 ssh2",
        ]
        failures, _ = demo.parse_events(lines)
        verdict, severity, reason, action = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(verdict, demo.NO_ALERT)
        self.assertEqual(severity, "Info")
        self.assertNotIn("typo", reason.lower())
        self.assertNotIn("no action", action.lower())
        self.assertIn("review", reason.lower())

    def test_login_between_failures_below_the_threshold_is_not_hidden(self):
        lines = [
            failure(10, user="deploy"),
            failure(20, user="deploy"),
            "Dec  1 03:12:30 ubuntu sshd[1]: Accepted password for deploy "
            "from 203.0.113.10 port 40001 ssh2",
            failure(40, user="deploy"),
            failure(50, user="deploy"),
        ]
        failures, _ = demo.parse_events(lines)
        verdict, severity, reason, action = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(verdict, demo.NO_ALERT)
        self.assertEqual(severity, "Info")
        self.assertIn("login as deploy at 03:12:30", reason)
        self.assertIn("review", reason)
        self.assertNotIn("no action", action.lower())

    def test_failure_for_different_user_then_login_requests_review(self):
        lines = [
            failure(10, user="admin"),
            failure(20, user="admin"),
            "Dec  1 03:12:40 ubuntu sshd[1]: Accepted password for deploy "
            "from 203.0.113.10 port 40001 ssh2",
        ]
        failures, _ = demo.parse_events(lines)
        verdict, severity, reason, action = demo.classify(
            sorted(failures["203.0.113.10"]), demo.parse_accepted(lines), (), "203.0.113.10"
        )
        self.assertEqual(verdict, demo.NO_ALERT)
        self.assertEqual(severity, "Info")
        self.assertNotIn("typo", reason.lower())
        self.assertNotIn("no action", action.lower())
        self.assertIn("review", reason.lower())

    def test_main_exit_codes_follow_the_expectation(self):
        import contextlib
        import io

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(demo.main(EVIDENCE / "sample-auth.log"), 0)
            self.assertEqual(demo.main(EVIDENCE / "scenario-typo-auth.log"), 1)
            self.assertEqual(
                demo.main(EVIDENCE / "scenario-typo-auth.log", expect_alert=False), 0
            )


if __name__ == "__main__":
    unittest.main()
