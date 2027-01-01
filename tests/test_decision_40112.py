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
    """{case: [(event, final rule id, tried rules, matched rules)]} from the filtered output."""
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
            event = [body[len("full event: "):].strip("'"), None, set(), set()]
        elif body.startswith("Trying rule: "):
            event[2].add(body.split()[2])
        elif re.fullmatch(r"\*Rule \d+ matched", body):
            event[3].add(body.split()[1])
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
        "M5": ["5760"] * 4 + ["100002"] + ["5760"] * 3 + ["5715"],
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
        if not rows or "40112" not in rows[-1][2]:
            errors.append(f"{case}: 40112 was not tried on the success")
        matched = [i for i, row in enumerate(rows) if "40112" in row[3]]
        if matched != ([len(ids) - 1] if case == "S1" else []):
            errors.append(f"{case}: 40112 matched on rows {matched}")
        if case == "M5":
            if any("5763" not in row[2] for row in rows[:-1]):
                errors.append("M5: 5763 was not tried on every failure")
            if any("5763" in row[3] for row in rows):
                errors.append("M5: 5763 matched")
    # Also catch a match line placed where the parser would not tie it to an event.
    sections = dict(zip(*[iter(re.split(r"^=== (\w+) ===$", evidence, flags=re.M)[1:])] * 2))
    for case, rules in (("M1", ["40112"]), ("M5", ["5763", "40112"])):
        for rule in rules:
            if re.search(rf"^\d+: \*Rule {rule} matched", sections[case], re.M):
                errors.append(f"{case}: a {rule} match line is present")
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
        head, m5 = self.evidence.split("=== M5 ===")
        with_m5 = lambda changed: head + "=== M5 ===" + changed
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
            "M5 eighth is 5763": with_m5(m5.replace("967: id: '5760'", "967: id: '5763'")),
            "M5 success fires 40112": with_m5(m5.replace("id: '5715'", "id: '40112'")),
            "M5 fifth is not 100002": with_m5(m5.replace("id: '100002'", "id: '5760'")),
            "M5 one failure less": with_m5(re.sub(r"863: .*\n961: .*\n967: .*\n", "", m5)),
            "M5 5763 match line": with_m5(m5.replace("967: id", "965: *Rule 5763 matched\n967: id")),
            "M5 40112 match line": with_m5(m5.replace("1102: id", "1101: *Rule 40112 matched\n1102: id")),
            "M5 5763 not tried on the eighth": with_m5(re.sub(r"961: .*\n", "", m5)),
            "M5 missing": head,
        }
        for name, text in mutations.items():
            with self.subTest(name):
                self.assertNotEqual(text, self.evidence)
                self.assertTrue(evidence_errors(text, self.runbook))


class DeployedFileNameTest(unittest.TestCase):
    SERVER_NAME = re.compile(r"(?<![\w-])ssh-bruteforce\.xml")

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


class FixIsNotCalledDeployedTest(unittest.TestCase):
    def test_docs_name_the_file_to_install_and_say_it_is_not_deployed(self):
        for path in (
            ROOT / "README.md",
            ROOT / "detections" / "README.md",
            ROOT / "docs" / "deploy-100002-load-order.md",
        ):
            with self.subTest(path.name):
                text = " ".join(path.read_text(encoding="utf-8").replace("*", "").split())
                self.assertIn("0279-ssh-bruteforce.xml", text)
                self.assertRegex(text, r"(?i)not (yet )?(deployed|run) on the server")


class OldClaimStaysOutTest(unittest.TestCase):
    def test_docs_do_not_make_the_old_claim(self):
        found = {
            str(doc.relative_to(ROOT)): old_claims(doc.read_text(encoding="utf-8")) for doc in DOCS
        }
        self.assertEqual({path: claims for path, claims in found.items() if claims}, {})

    def test_detections_readme_records_the_gap(self):
        text = (ROOT / "detections" / "README.md").read_text(encoding="utf-8")
        flat = " ".join(text.replace("*", "").split())
        self.assertIn("on `srv-npc` a success after only `100002` still raises no compromise alert", flat)
        self.assertIn("not yet deployed on the server", flat)
        self.assertNotIn("Decision: on hold", flat)

    def test_docs_no_longer_call_m5_untested(self):
        stale = re.compile(r"M5`?[^.|]{0,60}\bnot (?:been )?(?:run|tested)|Predicted side effect", re.I)
        found = [doc.name for doc in DOCS if stale.search(" ".join(doc.read_text(encoding="utf-8").split()))]
        self.assertEqual(found, [])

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
