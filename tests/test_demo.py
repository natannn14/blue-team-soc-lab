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


if __name__ == "__main__":
    unittest.main()
