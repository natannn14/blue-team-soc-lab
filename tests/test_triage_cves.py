"""Tests for scripts/triage_cves.py (context-based CVE prioritization)."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import triage_cves as tc  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "trivy-synthetic.json"


def prio(cvss, exposure="internal", kev=False, exploit=False, crit="medium"):
    return tc.prioritize(cvss, exposure, kev, exploit, crit)[0]


class PriorityRulesTest(unittest.TestCase):
    def test_critical_with_public_exploit_on_internet_is_p1(self):
        self.assertEqual(prio(9.1, "internet", exploit=True), "P1")

    def test_cvss_alone_does_not_make_p1(self):
        # The point of the exercise: 9.8 on an internal asset, no exploit evidence.
        self.assertEqual(prio(9.8, "internal"), "P2")
        self.assertEqual(prio(9.8, "internet"), "P2")

    def test_internal_high_without_exploit_is_p2(self):
        self.assertEqual(prio(7.5, "isolated"), "P2")

    def test_known_exploited_is_p1_whatever_the_score(self):
        self.assertEqual(prio(5.0, "internal", kev=True), "P1")
        self.assertEqual(prio(None, "internal", kev=True), "P1")

    def test_public_exploit_on_internal_high_stays_p2(self):
        self.assertEqual(prio(8.0, "internal", exploit=True), "P2")

    def test_medium_moves_up_with_one_signal(self):
        self.assertEqual(prio(5.3), "P3")
        self.assertEqual(prio(5.3, "internet"), "P2")
        self.assertEqual(prio(5.3, exploit=True), "P2")
        self.assertEqual(prio(5.3, crit="high"), "P2")

    def test_low_is_p4_and_only_moves_one_level(self):
        self.assertEqual(prio(2.0), "P4")
        self.assertEqual(prio(2.0, "internet", exploit=True, crit="high"), "P3")

    def test_context_never_lowers_a_finding(self):
        # "isolated" and low criticality cannot push a High below P2.
        self.assertEqual(prio(7.0, "isolated", crit="low"), "P2")

    def test_missing_score_goes_to_manual_review(self):
        self.assertEqual(prio(None), "P3")


class ScoreExtractionTest(unittest.TestCase):
    def test_nvd_score_wins(self):
        vuln = {"CVSS": {"redhat": {"V3Score": 9.9}, "nvd": {"V3Score": 7.5}}}
        self.assertEqual(tc.cvss_v3(vuln), (7.5, "nvd"))

    def test_other_source_used_when_nvd_missing(self):
        self.assertEqual(tc.cvss_v3({"CVSS": {"redhat": {"V3Score": 5.3}}}), (5.3, "redhat"))

    def test_severity_label_is_the_last_resort(self):
        score, source = tc.cvss_v3({"Severity": "HIGH"})
        self.assertEqual(score, 7.5)
        self.assertIn("severity label", source)

    def test_nothing_known(self):
        self.assertEqual(tc.cvss_v3({}), (None, "none"))


class EndToEndTest(unittest.TestCase):
    def setUp(self):
        self.report = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def test_fixture_is_labelled_synthetic(self):
        # A fixture must never be mistaken for evidence.
        self.assertIn("SYNTHETIC", self.report["_note"])

    def test_the_two_report_findings_get_different_priorities(self):
        context = {
            "exposure": "internet",
            "public_exploit": ["CVE-2024-5535"],
        }
        by_cve = {f["cve"]: f for f in tc.build_findings(self.report, context)}
        self.assertEqual(by_cve["CVE-2024-5535"]["priority"], "P1")
        self.assertEqual(by_cve["CVE-2023-5363"]["priority"], "P2")

    def test_same_cve_in_two_targets_is_listed_once(self):
        findings = tc.build_findings(self.report, {"exposure": "internal"})
        ids = [f["cve"] for f in findings]
        self.assertEqual(ids.count("CVE-2099-0001"), 1)

    def test_findings_are_sorted_most_urgent_first(self):
        findings = tc.build_findings(self.report, {"exposure": "internet", "public_exploit": ["CVE-2024-5535"]})
        priorities = [f["priority"] for f in findings]
        self.assertEqual(priorities, sorted(priorities))
        self.assertEqual(findings[0]["cve"], "CVE-2024-5535")

    def test_no_fix_changes_the_action(self):
        findings = {f["cve"]: f for f in tc.build_findings(self.report, {})}
        self.assertIn("upgrade libssl3 to 3.1.6-r0", findings["CVE-2024-5535"]["action"])
        self.assertIn("no fix released", findings["CVE-2099-0002"]["action"])

    def test_output_records_what_was_scanned(self):
        prov = tc.provenance(self.report, {"exposure": "internal", "checked_on": "2026-12-17"})
        self.assertIn("sha256:", prov["repo_digests"][0])
        table = tc.render_markdown(prov, tc.build_findings(self.report, {}))
        self.assertIn("Repo digests", table)
        self.assertIn("2026-12-17", table)

    def test_missing_digest_is_called_out(self):
        report = {"ArtifactName": "alpine:latest", "Results": []}
        table = tc.render_markdown(tc.provenance(report, {}), [])
        self.assertIn("not reproducible", table)

    def test_cli_fail_on_p1(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Path(tmp) / "ctx.json"
            ctx.write_text(json.dumps({"exposure": "internet", "known_exploited": ["CVE-2024-5535"]}))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(tc.main([str(FIXTURE), "--context", str(ctx), "--fail-on-p1"]), 1)
                self.assertEqual(tc.main([str(FIXTURE), "--fail-on-p1"]), 0)


if __name__ == "__main__":
    unittest.main()
