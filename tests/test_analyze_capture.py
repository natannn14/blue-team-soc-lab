"""Unit tests for scripts/analyze_capture.py."""

import importlib.util
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "analyze_capture.py"
spec = importlib.util.spec_from_file_location("analyze_capture", SCRIPT)
analyzer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyzer)

SAMPLE = pathlib.Path(__file__).resolve().parents[1] / "evidence" / "sample-tcpdump.txt"


class TestAnalyzeCapture(unittest.TestCase):
    def test_sample_capture(self):
        result = analyzer.analyze(SAMPLE.read_text(encoding="utf-8"))
        self.assertIn("example.com", result["dns_queries"])
        self.assertEqual(result["http_hosts"].get("example.com"), 2)
        types = {f["type"] for f in result["findings"]}
        self.assertIn("long_dns_name", types)
        self.assertIn("non_browser_user_agent", types)

    def test_clean_capture_has_no_findings(self):
        text = (
            "03:00:00 IP 192.168.1.50.1 > 8.8.8.8.53: 1+ A? example.com. (29)\n"
            "Host: example.com\n"
            "User-Agent: Mozilla/5.0 Chrome/120.0\n"
        )
        result = analyzer.analyze(text)
        self.assertEqual(result["findings"], [])


if __name__ == "__main__":
    unittest.main()
