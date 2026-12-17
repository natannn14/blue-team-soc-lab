"""Keep the documentation honest: numbers and links in the docs must match the repo."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = [
    ROOT / "README.md",
    ROOT / "lab" / "README.md",
    ROOT / "detections" / "README.md",
    *sorted((ROOT / "docs").glob("*.md")),
    *sorted((ROOT / "reports").glob("*.md")),
    *sorted((ROOT / "playbooks").glob("*.md")),
]
REPO_DIRS = ("scripts/", "tests/", "detections/", "evidence/", "reports/", "playbooks/", "docs/", "lab/")


def test_count():
    suite = unittest.TestLoader().discover(str(ROOT / "tests"))
    return suite.countTestCases()


class DocsMatchRepoTest(unittest.TestCase):
    def test_readme_test_count_is_current(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        claimed = {int(n) for n in re.findall(r"(\d+) unit tests", readme)}
        self.assertTrue(claimed, "README no longer states a test count")
        self.assertEqual(claimed, {test_count()}, "update the test count in README.md")

    def test_markdown_links_point_to_files_that_exist(self):
        broken = []
        for doc in DOCS:
            for target in re.findall(r"\]\(([^)\s]+)\)", doc.read_text(encoding="utf-8")):
                if re.match(r"(https?:|mailto:|#)", target):
                    continue
                path = (doc.parent / target.split("#")[0]).resolve()
                if not path.exists():
                    broken.append(f"{doc.relative_to(ROOT)} -> {target}")
        self.assertEqual(broken, [])

    def test_repo_paths_named_in_backticks_exist(self):
        missing = []
        for doc in DOCS:
            if "template" in doc.name:  # templates name evidence that does not exist yet
                continue
            for ref in re.findall(r"`([^`\s]+)`", doc.read_text(encoding="utf-8")):
                ref = ref.split("::")[0]  # tests/test_x.py::test_name
                if ref.startswith(REPO_DIRS) and not any(c in ref for c in "*<>$") and "..." not in ref:
                    if not (ROOT / ref.rstrip("/")).exists():
                        missing.append(f"{doc.relative_to(ROOT)} -> {ref}")
        self.assertEqual(missing, [])

    def test_completed_phases_are_not_described_as_planned_elsewhere(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        done = re.findall(r"- \[x\] \*\*Phase (\d+)", readme)
        walkthrough = (ROOT / "docs" / "interview-walkthrough.md").read_text(encoding="utf-8")
        for phase in done:
            self.assertNotRegex(
                walkthrough,
                rf"(?i)phase {phase}\b[^.\n]*\b(planned|next)\b",
                f"walkthrough still calls Phase {phase} planned",
            )


if __name__ == "__main__":
    unittest.main()
