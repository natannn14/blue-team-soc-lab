"""Every custom Wazuh rule must say which stock rule it resembles.

This keeps a detection that Wazuh already ships from being presented as new.
The link is pinned to the Wazuh version the lab runs.
"""

import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULE_FILES = [
    *sorted((ROOT / "detections").glob("*.xml")),
    ROOT / "lab" / "dashboard" / "soclab-live.xml",
]
DETECTIONS_README = ROOT / "detections" / "README.md"
STOCK_LINK = re.compile(r"https://github\.com/wazuh/wazuh/blob/v4\.14\.11/ruleset/rules/[^\s)]+")
STOCK_ID = re.compile(r"`(\d{4,5})`")


def custom_rule_ids():
    ids = {}
    for path in RULE_FILES:
        tree = ET.parse(path)
        for rule in tree.findall(".//rule"):
            rid = rule.attrib["id"]
            ids[rid] = path.relative_to(ROOT).as_posix()
    return ids


class WazuhRulesDocsTest(unittest.TestCase):
    def test_rule_files_are_well_formed_xml(self):
        self.assertTrue(RULE_FILES, "no Wazuh rule XML files found")
        for path in RULE_FILES:
            tree = ET.parse(path)
            self.assertTrue(tree.findall(".//rule"), f"no <rule> elements in {path}")

    def test_every_custom_rule_cites_closest_stock_rule(self):
        text = DETECTIONS_README.read_text(encoding="utf-8")
        rows = {}
        for line in text.splitlines():
            if not line.startswith("|"):
                continue
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if len(cells) < 3:
                continue
            match = re.match(r"^`(\d+)`", cells[0])
            if match:
                rows[match.group(1)] = line

        missing = []
        for rid, rel_path in sorted(custom_rule_ids().items()):
            row = rows.get(rid)
            if not row:
                missing.append(f"{rid} ({rel_path}): missing row in detections/README.md")
                continue
            stock_ids = [n for n in STOCK_ID.findall(row) if int(n) < 100000]
            if not STOCK_LINK.search(row) or not stock_ids:
                missing.append(
                    f"{rid} ({rel_path}): row must cite a stock rule ID and link to wazuh/wazuh ruleset/rules/"
                )

        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
