"""Prove the Sigma rule logic fires on the sample auth log."""
import re
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TestSigmaRule(unittest.TestCase):
    def test_rule_threshold_and_sample_log_trigger(self):
        rule = (ROOT / "detections/sigma-ssh-bruteforce.yml").read_text()
        self.assertIn("Failed password", rule)
        m = re.search(r"count\(\) by src_ip >= (\d+)", rule)
        self.assertIsNotNone(m)
        threshold = int(m.group(1))
        log = (ROOT / "evidence/sample-auth.log").read_text()
        ips = re.findall(r"Failed password for \S+ from (\S+)", log)
        counts = Counter(ips)
        self.assertTrue(any(c >= threshold for c in counts.values()),
                        f"sample log must trigger rule: {counts} vs >={threshold}")


if __name__ == "__main__":
    unittest.main()
