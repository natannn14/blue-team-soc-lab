"""The engine check must not pass on empty, truncated or failed wazuh-logtest output.

Canned text only: no Docker here. The real engine runs in scripts/wazuh_engine_check.py.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import wazuh_engine_check as check  # noqa: E402
from test_decision_40112 import EVIDENCE, parse_evidence  # noqa: E402

LINE = "Dec  1 03:12:45 ubuntu sshd[1234]: Failed password for root from 203.0.113.45 port 52341 ssh2"
HEADER = "Starting wazuh-logtest v4.14.11\nType one log per line\n\n"


def event(line=LINE, rule="5760", level="5"):
    return (
        "\n**Phase 1: Completed pre-decoding.\n"
        f"\tfull event: '{line}'\n"
        "\n**Phase 2: Completed decoding.\n"
        "\tname: 'sshd'\n"
        "\n**Phase 3: Completed filtering (rules).\n"
        f"\tid: '{rule}'\n"
        f"\tlevel: '{level}'\n"
        "\tdescription: 'sshd: authentication failed.'\n"
        "\tmitre.id: '['T1110.001']'\n"
        "**Alert to be generated.\n"
    )


def findings(output, lines=(LINE,), returncode=0):
    return check.case_findings("X", list(lines), check.expect("5760") * len(lines), returncode, output)


def kinds(found):
    return {kind for kind, _ in found}


class ParseLogtestTest(unittest.TestCase):
    def test_complete_output_has_no_findings(self):
        self.assertEqual(check.parse_logtest(HEADER + event()), [(LINE, "5760", 5)])
        self.assertEqual(findings(HEADER + event()), [])

    def test_empty_output_is_rejected(self):
        for output in ("", HEADER):
            with self.subTest(output=output):
                self.assertIn(("infrastructure", "X: no results"), findings(output))

    def test_connection_failure_is_rejected_although_the_exit_code_is_zero(self):
        output = HEADER + "** Wazuh-logtest error when connecting with wazuh-analysisd\n"
        self.assertIn(("infrastructure", "X: wazuh-logtest could not connect"), findings(output))

    def test_truncated_output_is_rejected(self):
        full = HEADER + event()
        for cut in ("**Phase 2", "**Phase 3", "\tid:", "\tlevel:", "5'\n\tdescription"):
            with self.subTest(cut):
                self.assertIn("mismatch", kinds(findings(full[:full.index(cut)])))

    def test_missing_result_for_a_line_is_rejected(self):
        found = findings(HEADER + event(), lines=(LINE, LINE))
        self.assertIn(("infrastructure", "X: 1 results for 2 lines"), found)

    def test_extra_or_reordered_results_are_rejected(self):
        self.assertTrue(findings(HEADER + event() + event()))
        self.assertIn("infrastructure", kinds(findings(HEADER + event(line="something else"))))

    def test_wrong_rule_or_level_is_a_mismatch(self):
        for changed in (event(rule="5715"), event(level="6")):
            self.assertEqual(kinds(findings(HEADER + changed)), {"mismatch"})

    def test_session_warnings_and_errors_are_rejected(self):
        for message in (
            "** Wazuh-Logtest: WARNING: (7620): Signature ID '99999' was not found.",
            "** Wazuh-logtest error (1226): Error reading XML file",
            'New session was created with token "abc"',
        ):
            with self.subTest(message):
                self.assertIn("load-warning", kinds(findings(HEADER + message + "\n" + event())))

    def test_nonzero_exit_is_rejected(self):
        self.assertIn("infrastructure", kinds(findings(HEADER + event(), returncode=1)))


class EngineLogTest(unittest.TestCase):
    def test_only_problem_lines_are_reported(self):
        info = "2027/01/01 00:00:00 wazuh-analysisd: INFO: Total rules enabled: '8458'"
        for level, kind in (("WARNING", "load-warning"), ("ERROR", "load-error"),
                            ("CRITICAL", "load-error")):
            line = f"2027/01/01 00:00:00 wazuh-analysisd: {level}: something"
            self.assertEqual(check.log_findings(f"{info}\n{line}\n"), [(kind, line)])


class MutantVerdictTest(unittest.TestCase):
    WANTED = ("mismatch", "M1 line 5")

    def test_only_the_expected_reason_counts(self):
        reason = ("mismatch", "M1 line 5: expected 100002/10, got 5760/5")
        self.assertTrue(check.caught([reason], self.WANTED))
        self.assertFalse(check.caught([], self.WANTED))
        self.assertFalse(check.caught([("load-error", "M1 line 5")], self.WANTED))
        self.assertFalse(check.caught([reason, ("infrastructure", "docker create failed")], self.WANTED))

    def test_every_mutant_changes_the_server_rules(self):
        server = check.repo_files(check.SERVER_RULES)
        for name, change, _ in check.MUTANTS:
            with self.subTest(name):
                self.assertNotEqual(change(server), server)


class CasesMatchTheEvidenceTest(unittest.TestCase):
    def test_before_fix_cases_expect_what_the_real_server_returned(self):
        observed = parse_evidence(EVIDENCE.read_text(encoding="utf-8"))
        cases = {name: (lines, expected) for name, lines, expected in check.before_fix_cases()}
        self.assertEqual(sorted(cases), sorted(observed))
        for name, rows in observed.items():
            with self.subTest(name):
                lines, expected = cases[name]
                self.assertEqual(lines, [row[0] for row in rows])
                self.assertEqual([rule for rule, _ in expected], [row[1] for row in rows])

    def test_the_fix_changes_only_the_success_line_of_m1_and_m5(self):
        before = {name: (lines, expected) for name, lines, expected in check.before_fix_cases()}
        after = {name: (lines, expected) for name, lines, expected in check.server_cases()}
        for name, (lines, expected) in before.items():
            with self.subTest(name):
                self.assertEqual(after[name][0], lines)
                if name == "S1":
                    self.assertEqual(after[name][1], expected)
                else:
                    self.assertEqual(expected[-1], ("5715", 3))
                    self.assertEqual(after[name][1], expected[:-1] + [("40112", 12)])

    def test_the_100002_file_loads_before_stock_40112_only_with_the_fix(self):
        # Files load by name; 0095 holds 5760 and 0280 holds 40112.
        self.assertTrue("0095-sshd_rules.xml" < check.HOLDER < "0280-attack_rules.xml")
        self.assertGreater(check.OLD_HOLDER, "0280-attack_rules.xml")

    def test_control_uses_the_m5_lines_without_the_100002_file(self):
        [(_, lines, _)] = check.control_cases()
        self.assertEqual(lines, check.runbook_lines("M5"))
        holder = (ROOT / check.SERVER_RULES[check.CONTROL_WITHOUT]).read_text(encoding="utf-8")
        self.assertIn('id="100002"', holder)


if __name__ == "__main__":
    unittest.main()
