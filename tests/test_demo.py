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


if __name__ == "__main__":
    unittest.main()
