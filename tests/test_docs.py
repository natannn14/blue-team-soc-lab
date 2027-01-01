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
FENCE_START = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
FENCE_END = re.compile(r"^ {0,3}(`{3,}|~{3,})\s*$")


def markdown_document_errors(text):
    lines = text.splitlines()
    content_lines = [(index, line.strip()) for index, line in enumerate(lines) if line.strip()]
    errors = []
    if not content_lines or not re.fullmatch(r"#\s+\S.*", content_lines[0][1]):
        errors.append("missing H1 title")
    title_index = content_lines[0][0] if content_lines else -1
    has_body = any(
        index > title_index
        and not line.startswith("#")
        and line not in {"---", "***", "___"}
        and not re.fullmatch(r"(`{3,}|~{3,})", line)
        for index, line in content_lines
    )
    if not has_body:
        errors.append("missing body content")

    fence = None
    for line in lines:
        if fence is None:
            opening = FENCE_START.match(line)
            if opening:
                marker = opening.group(1)
                fence = (marker[0], len(marker))
        else:
            closing = FENCE_END.match(line)
            if closing:
                marker = closing.group(1)
                if marker[0] == fence[0] and len(marker) >= fence[1]:
                    fence = None
    if fence is not None:
        errors.append("unclosed fenced code block")
    return errors


def markdown_files():
    return sorted(
        path for path in ROOT.rglob("*.md")
        # .github templates start with YAML front matter, not a title
        if not {".git", ".github"} & set(path.relative_to(ROOT).parts)
    )


def test_count():
    suite = unittest.TestLoader().discover(str(ROOT / "tests"))
    return suite.countTestCases()


class DocsMatchRepoTest(unittest.TestCase):
    def test_markdown_documents_have_title_body_and_closed_fences(self):
        docs = markdown_files()
        self.assertTrue(docs, "no Markdown files discovered")
        invalid = {
            str(doc.relative_to(ROOT)): markdown_document_errors(doc.read_text(encoding="utf-8"))
            for doc in docs
        }
        invalid = {path: errors for path, errors in invalid.items() if errors}
        self.assertEqual(invalid, {})

    def test_markdown_document_validator_rejects_empty_or_truncated_content(self):
        for text in ("", " \n\t ", "# Title", "# Title\n\n```python\nprint('cut')\n"):
            with self.subTest(text=text):
                self.assertTrue(markdown_document_errors(text))
        self.assertEqual(markdown_document_errors("# Title\n\nActual body.\n"), [])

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
        readme = (ROOT / "docs" / "portfolio.md").read_text(encoding="utf-8")
        done = re.findall(r"- \[x\] \*\*Phase (\d+)", readme)
        walkthrough = (ROOT / "docs" / "interview-walkthrough.md").read_text(encoding="utf-8")
        self.assertTrue(done, "no completed phase found in the roadmap")
        for phase in done:
            self.assertNotRegex(
                walkthrough,
                rf"(?i)phase {phase}\b[^.\n]*\b(planned|next)\b",
                f"walkthrough still calls Phase {phase} planned",
            )


if __name__ == "__main__":
    unittest.main()
