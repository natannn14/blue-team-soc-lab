"""The 40112 decision must match the recorded evidence, and the old claim must stay out.

The claim check is a text check: it knows the wordings listed below and close variants.
A new paraphrase ("the stock rule handles that case") gets through, so it does not
replace reading the docs.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence" / "phase6-wazuh-logtest-40112.txt"
RUNBOOK = ROOT / "docs" / "wazuh-logtest-40112-runbook.md"
DOCS = [
    ROOT / "README.md",
    ROOT / "lab" / "README.md",
    ROOT / "detections" / "README.md",
    *sorted((ROOT / "detections").glob("*.xml")),
    *sorted((ROOT / "docs").glob("*.md")),
    *sorted((ROOT / "reports").glob("*.md")),
    *sorted((ROOT / "playbooks").glob("*.md")),
]

GAP = r"(?:(?!\b(?:not|never|não|nao|nem)\b|n't)[^.;|])"  # same sentence, no negation
OLD_CLAIMS = [
    rf"40112\b{GAP}{{0,60}}?\b(?:covers|covered|cobre|already detects|already catches)\b",
    rf"\b(?:covered|coberto|coberta)\b{GAP}{{0,60}}?\b(?:by|pela|por)\b{GAP}{{0,40}}?40112",
    r"\balready ships (?:this|that) detection\b",
    r"\b(?<!not )(?<!não )(?:use|usar|keep) (?:the |a )?(?:stock |wazuh's )?(?:rule |regra )?40112\b",
    rf"\bconfirm\b{GAP}{{0,60}}?\b40112 fires\b",
    rf"\bexpected\b{GAP}{{0,90}}?100002\b{GAP}{{0,90}}?40112",
]


def old_claims(text):
    flat = " ".join(re.sub(r"[`*\"]", "", text).split()).lower()
    return [m.group(0) for pattern in OLD_CLAIMS for m in re.finditer(pattern, flat)]


def parse_evidence(text):
    """{case: [(event, final rule id, 40112 tried, 40112 matched)]} from the show output."""
    cases, case, event, last_number = {}, None, None, 0
    for line in text.splitlines():
        marker = re.fullmatch(r"=== (\w+) ===", line)
        if marker:
            case, event, last_number = marker.group(1), None, 0
            cases[case] = []
            continue
        row = re.fullmatch(r"(\d+): (.*)", line)
        if not (case and row):
            continue
        number, body = int(row.group(1)), row.group(2)
        if number <= last_number:
            raise ValueError(f"{case}: grep line numbers out of order at {number}")
        last_number = number
        if body.startswith("full event: "):
            event = [body[len("full event: "):].strip("'"), None, False, False]
        elif body.startswith("Trying rule: 40112 "):
            event[2] = True
        elif body == "*Rule 40112 matched":
            event[3] = True
        elif body.startswith("id: "):
            event[1] = body[len("id: "):].strip("'")
            cases[case].append(tuple(event))
    return cases


def runbook_events(text, case):
    block = re.search(rf"```bash\n# case {case}: .*?```", text, re.S).group(0)
    return [line for line in block.splitlines() if " sshd[" in line]


def evidence_errors(evidence, runbook):
    cases = parse_evidence(evidence)
    expected = {
        "M1": ["5760"] * 4 + ["100002", "5715"],
        "S1": ["5710"] * 7 + ["5712", "40112"],
    }
    errors = []
    if sorted(cases) != sorted(expected):
        return [f"cases are {sorted(cases)}"]
    for case, ids in expected.items():
        rows = cases[case]
        if [row[0] for row in rows] != runbook_events(runbook, case):
            errors.append(f"{case}: events differ from the runbook")
        if [row[1] for row in rows] != ids:
            errors.append(f"{case}: final rules are {[row[1] for row in rows]}")
        if not rows or not rows[-1][2]:
            errors.append(f"{case}: 40112 was not tried on the success")
        matched = [i for i, row in enumerate(rows) if row[3]]
        if matched != ([len(ids) - 1] if case == "S1" else []):
            errors.append(f"{case}: 40112 matched on rows {matched}")
    if "Rule 40112 matched" in evidence.split("=== S1 ===")[0]:
        errors.append("M1: a 40112 match line is present")
    return errors


class EvidenceSupportsDecisionTest(unittest.TestCase):
    def setUp(self):
        self.evidence = EVIDENCE.read_text(encoding="utf-8")
        self.runbook = RUNBOOK.read_text(encoding="utf-8")

    def test_evidence_supports_the_decision(self):
        self.assertEqual(evidence_errors(self.evidence, self.runbook), [])

    def test_changed_evidence_is_rejected(self):
        m1, s1 = self.evidence.split("=== S1 ===")
        join = lambda first, second: first + "=== S1 ===" + second
        mutations = {
            "M1 success fires 40112": join(m1.replace("id: '5715'", "id: '40112'"), s1),
            "M1 match line": join(m1.replace("733: id", "732: *Rule 40112 matched\n733: id"), s1),
            "M1 fifth is not 100002": join(m1.replace("id: '100002'", "id: '5760'"), s1),
            "M1 one failure less": join(re.sub(r"129: .*\n233: .*\n", "", m1), s1),
            "M1 other address": join(m1.replace("203.0.113.45 port 52347", "198.51.100.7 port 52347"), s1),
            "M1 40112 never tried": join(re.sub(r"730: .*\n", "", m1), s1),
            "S1 eighth is not 5712": join(m1, s1.replace("id: '5712'", "id: '5710'")),
            "S1 success does not fire": join(m1, s1.replace("id: '40112'", "id: '5715'")),
            "S1 no match line": join(m1, s1.replace("1037: *Rule 40112 matched\n", "")),
            "S1 missing": m1,
        }
        for name, text in mutations.items():
            with self.subTest(name):
                self.assertNotEqual(text, self.evidence)
                self.assertTrue(evidence_errors(text, self.runbook))


class DeployedFileNameTest(unittest.TestCase):
    SERVER_NAME = re.compile(r"(?<!wazuh-)\bssh-bruteforce\.xml")

    def test_docs_name_the_file_deployed_on_the_server(self):
        evidence = EVIDENCE.read_text(encoding="utf-8")
        self.assertIn('WAZUH_VERSION="v4.14.11"', evidence)
        self.assertIn('/var/ossec/etc/rules/ssh-bruteforce.xml:11:  <rule id="100002"', evidence)
        self.assertNotRegex(evidence, r'xml:\d+:\s*<rule id="100005"')
        for path in (
            ROOT / "detections" / "README.md",
            ROOT / "detections" / "wazuh-ssh-bruteforce-then-success.xml",
            RUNBOOK,
        ):
            with self.subTest(path.name):
                self.assertRegex(path.read_text(encoding="utf-8"), self.SERVER_NAME)


class OldClaimStaysOutTest(unittest.TestCase):
    def test_docs_do_not_make_the_old_claim(self):
        found = {
            str(doc.relative_to(ROOT)): old_claims(doc.read_text(encoding="utf-8")) for doc in DOCS
        }
        self.assertEqual({path: claims for path, claims in found.items() if claims}, {})

    def test_detections_readme_records_the_gap(self):
        text = (ROOT / "detections" / "README.md").read_text(encoding="utf-8")
        flat = " ".join(text.replace("*", "").split())
        self.assertIn("A success after only `100002` raises no compromise alert", flat)
        self.assertNotIn("Decision: on hold", flat)

    def test_claim_check_catches_rewordings_and_allows_negations(self):
        for text in (
            "`40112` already covers a login from the same IP.",
            "The stock rule `40112`\ncovers that case.",
            "A regra `40112` já cobre o login após a `100002`.",
            "This is **already covered** by Wazuh's stock rule `40112`.",
            "Wazuh already ships that detection.",
            "**Decision: use `40112`, do not deploy `100005`.**",
            "Use the stock rule 40112 instead.",
            "Confirm with `wazuh-logtest` that `40112` fires after `100002`.",
            "Expected: `100002` on the fifth line and the stock rule `40112` on the sixth.",
        ):
            with self.subTest(text):
                self.assertTrue(old_claims(text))
        for text in (
            "`40112` does not cover `100002`.",
            "`40112` não cobre a `100002`.",
            "Do not use `40112` for this.",
            "`40112` fired after `5712` but not after `100002`.",
        ):
            with self.subTest(text):
                self.assertEqual(old_claims(text), [])


if __name__ == "__main__":
    unittest.main()
