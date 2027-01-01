"""The log lines in the wazuh-logtest runbook must be what each case header says they are.

The owner pastes these blocks into a real manager, so a wrong count or address would
silently change what a control proves.
"""

import re
import unittest
from pathlib import Path

RUNBOOK = Path(__file__).resolve().parents[1] / "docs" / "wazuh-logtest-40112-runbook.md"
HEADER = re.compile(
    r"# case (\w+): failed=(\d+) kind=(password|invalid) ip=(\S+) success=(\S+) wait=(\d+)\n"
)
TEST_NET = ("192.0.2.", "198.51.100.", "203.0.113.")


class LogtestRunbookTest(unittest.TestCase):
    def test_each_case_has_the_lines_its_header_states(self):
        text = RUNBOOK.read_text(encoding="utf-8")
        blocks = [b for b in re.findall(r"```bash\n(.*?)```", text, re.S) if b.startswith("# case ")]
        self.assertEqual(
            [HEADER.match(b).group(1) for b in blocks],
            ["M1", "S1", "S2", "S3", "S4", "S5", "M2", "M3", "M4", "M5"],
        )
        for block in blocks:
            case, failed, kind, ip, success, wait = HEADER.match(block).groups()
            with self.subTest(case=case):
                events = [line for line in block.splitlines() if " sshd[" in line]
                self.assertEqual(len(events), int(failed) + 1)
                for line in events[:-1]:
                    self.assertIn("Failed password for ", line)
                    self.assertEqual("invalid user" in line, kind == "invalid")
                    self.assertIn(f" from {ip} port ", line)
                    self.assertNotIn("lab-", line)  # would hit the live demo's rule 100003
                self.assertIn("Accepted password for ", events[-1])
                self.assertIn(f" from {success} port ", events[-1])
                self.assertEqual(re.findall(r"^sleep (\d+)$", block, re.M), [wait] if int(wait) else [])
                self.assertTrue(ip.startswith(TEST_NET) and success.startswith(TEST_NET))


if __name__ == "__main__":
    unittest.main()
