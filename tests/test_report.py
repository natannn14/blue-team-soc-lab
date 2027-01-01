"""Tests for the plain-language report and the static page (scripts/report.py)."""

import contextlib
import io
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import report  # noqa: E402

EVIDENCE = ROOT / "evidence"
IP = "203.0.113.10"


def line(second, message):
    return f"Dec  1 03:12:{second:02d} host sshd[12]: {message}"


def fail(user="root", ip=IP):
    return f"Failed password for {user} from {ip} port 5000 ssh2"


def ok(user="deploy", ip=IP):
    return f"Accepted password for {user} from {ip} port 5000 ssh2"


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = report.main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class VerdictTest(unittest.TestCase):
    def test_many_refused_attempts_are_never_a_quiet_result(self):
        # A key-only server logs no "Failed password" at all.
        refused = [line(i, f"Invalid user u{i} from {IP} port 1") for i in range(20)]
        login = line(40, "Accepted publickey for ana from 192.0.2.5 port 1 ssh2: ED25519 SHA256:x")
        root = [line(i, f"Connection closed by authenticating user root {IP} port 1 [preauth]") for i in range(20)]
        for lines in (refused + [login], root + [login], refused):
            self.assertIn("20 linhas de tentativas recusadas", " ".join(report.analyze(lines).warnings))
        self.assertEqual(report.analyze(refused[:2] + [login]).warnings, [])

    def test_refused_keys_and_spread_failures_are_never_quiet(self):
        login = line(59, "Accepted publickey for ana from 192.0.2.5 port 1 ssh2: ED25519 SHA256:x")
        keys = [line(i, f"Failed publickey for deploy from {IP} port 1 ssh2: ED25519 SHA256:a") for i in range(30)]
        self.assertIn("30 linhas de tentativas recusadas", report.analyze(keys + [login]).warnings[0])
        spread = [line(i, fail(ip=f"198.51.100.{i}")) for i in range(1, 41)]
        result = report.analyze(spread)
        self.assertEqual(result.kind, report.BELOW)
        self.assertIn("40 senhas erradas, de 40 endereços", result.warnings[0])

    def test_login_before_the_attempt_reaches_the_headline(self):
        early = f"Dec  1 01:00:00 host sshd[1]: {ok()}"
        attack = [line(i, fail()) for i in range(6)]
        self.assertIn("antes disso houve login aceito", report.analyze([early] + attack).headline)
        self.assertNotIn("antes disso", report.analyze(attack).headline)

    def test_log_written_by_a_real_openssh_10(self):
        # Debian 13 container, rsyslog, 6 wrong passwords then a login from localhost.
        result = report.analyze(report.read_log(ROOT / "tests" / "fixtures" / "debian13-real-sshd.txt"))
        self.assertEqual(result.kind, report.COMPROMISED)
        self.assertEqual(len(result.sources[0].events), 6)
        self.assertEqual(result.sources[0].login[2], "deploy")

    def test_the_four_results(self):
        cases = {
            report.COMPROMISED: [line(i, fail()) for i in range(5)] + [line(30, ok())],
            report.ATTEMPTED: [line(i, fail()) for i in range(5)],
            report.BELOW: [line(1, fail())],
            report.UNREADABLE: [line(1, f"Invalid user admin from {IP} port 1")],
        }
        for expected, lines in cases.items():
            with self.subTest(expected):
                self.assertEqual(report.analyze(lines).kind, expected)

    def test_below_threshold_says_what_is_not_covered(self):
        html = report.report_page(report.analyze([line(1, fail())]), "x.log")
        self.assertIn("ataques lentos", html)
        self.assertIn("muitos endereços", html)

    def test_login_after_failures_below_threshold_is_in_the_headline(self):
        lines = [line(i, fail()) for i in range(4)] + [line(30, ok())]
        self.assertIn("houve login", report.analyze(lines).headline)

    def test_unread_accepted_line_is_warned_about(self):
        lines = [line(i, fail()) for i in range(5)]
        lines.append(line(30, f"Accepted password for ana maria from {IP} port 1 ssh2"))
        self.assertIn("Accepted", " ".join(report.analyze(lines).warnings))

    def test_never_promises_safety(self):
        forbidden = re.compile(r"(?<!/var/log/)\b(seguro|segura|safe|secure|sem ataques?|nenhum ataque|no attack)\b", re.I)
        pages = [report.site()]
        for lines in ([line(1, fail())], [line(1, ok())], ["nothing"]):
            pages.append(report.report_page(report.analyze(lines), "x.log"))
        for html in pages:
            self.assertIsNone(forbidden.search(html))


class HostileInputTest(unittest.TestCase):
    def test_script_and_escape_in_a_username(self):
        user = "<script>alert(1)</script>\x1b[31m\"'&"
        with tempfile.TemporaryDirectory() as tmp:
            log, out = Path(tmp) / "<img src=x>.log" if os.name != "nt" else Path(tmp) / "a.log", Path(tmp) / "r.html"
            text = [line(i, fail(user)) for i in range(5)] + [line(30, ok())]
            text.append(line(31, f"Invalid user {user} from {IP} port 1"))
            log.write_text("\n".join(text), encoding="utf-8")
            code, stdout, _ = run(log, "-o", out)
            html = out.read_text(encoding="utf-8")
        self.assertEqual(code, 0)
        self.assertNotIn("<script", html)
        self.assertNotIn("<img", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("\x1b", html + stdout)

    def test_page_has_a_strict_policy_and_loads_nothing(self):
        html = report.site()
        self.assertIn("default-src 'none'", html)
        self.assertNotIn("unsafe-inline", html)
        self.assertNotRegex(html, r"<(script|link|img|iframe|form|input|textarea)\b")
        self.assertNotIn("@import", html)
        self.assertNotIn("url(", html)

    def test_style_hash_matches_the_style(self):
        import base64
        import hashlib

        html = report.page("x", "")
        style = re.search(r"<style>(.*?)</style>", html, re.S).group(1)
        digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
        self.assertIn(f"style-src 'sha256-{digest}'", html)


class CommandTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def write(self, data):
        path = self.tmp / "in.log"
        path.write_bytes(data)
        return path

    def test_no_arguments_writes_report_html_from_the_sample(self):
        previous = Path.cwd()
        os.chdir(self.tmp)
        try:
            code, out, _ = run()
        finally:
            os.chdir(previous)
        self.assertEqual(code, 0)
        self.assertIn(str((self.tmp / "report.html").resolve()), out)
        self.assertIn("exemplo inventados", (self.tmp / "report.html").read_text(encoding="utf-8"))

    def test_bad_input_has_a_message_and_no_report(self):
        cases = {
            "missing": self.tmp / "nope.log",
            "folder": self.tmp,
            "empty": self.write(b""),
        }
        for name, path in cases.items():
            with self.subTest(name):
                code, _, err = run(path, "-o", self.tmp / "r.html")
                self.assertEqual(code, 2)
                self.assertTrue(err.startswith("Erro:"), err)
                self.assertFalse((self.tmp / "r.html").exists())

    def test_binary_and_gzip_are_refused(self):
        for data in (b"\x7fELF\x00\x01", b"\x1f\x8b\x08\x00abc"):
            with self.subTest(data=data):
                code, _, err = run(self.write(data), "-o", self.tmp / "r.html")
                self.assertEqual(code, 2)
                self.assertIn("Erro:", err)

    def test_utf16_from_windows_powershell_is_read(self):
        path = self.write((line(1, fail()) + "\r\n").encode("utf-16"))
        self.assertEqual(run(path, "-o", self.tmp / "r.html")[0], 0)

    def test_unreadable_log_writes_a_report_and_exits_1(self):
        code, out, _ = run(self.write(b"just text\n"), "-o", self.tmp / "r.html")
        self.assertEqual(code, 1)
        self.assertEqual(out.count("Não foi possível avaliar"), 1)
        self.assertTrue((self.tmp / "r.html").exists())

    def test_never_overwrites_the_log(self):
        path = self.write(line(1, fail()).encode())
        before = path.read_bytes()
        self.assertEqual(run(path, "-o", path)[0], 2)
        self.assertEqual(path.read_bytes(), before)

    def test_unwritable_output_and_bad_known_address(self):
        path = self.write(line(1, fail()).encode())
        self.assertEqual(run(path, "-o", self.tmp / "no" / "r.html")[0], 2)
        self.assertEqual(run(path, "--known", "not-an-ip", "-o", self.tmp / "r.html")[0], 2)


class SiteTest(unittest.TestCase):
    def test_committed_page_matches_a_fresh_build(self):
        committed = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertEqual(committed, report.site(), "run: python3 scripts/report.py --site")
        self.assertTrue((ROOT / "docs" / ".nojekyll").exists())

    def test_page_shows_the_four_examples(self):
        html = report.site()
        self.assertEqual(html.count("<details"), 4)
        for name, _, _ in report.EXAMPLES:
            self.assertTrue((EVIDENCE / name).exists())
            self.assertIn(name, html)


if __name__ == "__main__":
    unittest.main()
