"""Log formats the replay used to miss, and logs it must not call OK."""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import demo  # noqa: E402

IP = "203.0.113.10"


def iso(time, message, program="sshd"):
    return f"2026-12-01T{time} host {program}[12]: {message}"


def old(stamp, message):
    return f"{stamp} host sshd[12]: {message}"


def fail(user="root", ip=IP):
    return f"Failed password for {user} from {ip} port 5000 ssh2"


def ok(user="deploy", ip=IP):
    return f"Accepted password for {user} from {ip} port 5000 ssh2"


def verdict(lines, ip=IP):
    log = demo.scan(lines)
    return demo.classify(sorted(log.failures[ip]), log.accepted, (), ip)[0]


def run_demo(text, **kwargs):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "x.log"
        path.write_bytes(text.encode("utf-8"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = demo.main(path, **kwargs)
    return code, out.getvalue()


class FormatTest(unittest.TestCase):
    def test_impossible_dates_and_offsets_are_not_evaluated(self):
        for stamp in ("2026-12-01T03:12:40+99:99", "2026-12-01T03:12:40-03:60", "2026-13-01T03:12:40Z",
                      "0001-01-01T00:00:00+14:00", "9999-12-31T23:00:00-14:00"):
            with self.subTest(stamp):
                log = demo.scan([f"{stamp} host sshd[12]: {fail()}"] * 5)
                self.assertEqual((log.understood, len(log.unread)), (0, 5))

    def test_iso_timestamps_are_read(self):
        lines = [iso(f"03:12:4{i}.123456-03:00", fail()) for i in range(5)]
        lines.append(iso("03:12:59.000001-03:00", ok(), "sshd-session"))
        self.assertEqual(verdict(lines), demo.COMPROMISE)

    def test_iso_variants(self):
        for stamp in ("03:12:40Z", "03:12:40+0000", "03:12:40", "03:12:40.123456789+00:00"):
            with self.subTest(stamp):
                self.assertEqual(demo.scan([iso(stamp, fail())]).understood, 1)

    def test_mixed_offsets_are_ordered_by_instant(self):
        # 06:00:0x UTC failures; the login at 03:00:30-03:00 is 06:00:30 UTC.
        lines = [iso(f"06:00:0{i}+00:00", fail()) for i in range(5)]
        lines.append(iso("03:00:30-03:00", ok()))
        self.assertEqual(verdict(lines), demo.COMPROMISE)

    def test_traditional_lines_mixed_with_iso_use_the_same_clock(self):
        lines = [iso(f"03:00:0{i}-03:00", fail()) for i in range(5)]
        lines.append(old("Dec  1 03:00:30", ok()))
        self.assertEqual(verdict(lines), demo.COMPROMISE)

    def test_repeated_message_counts_every_repetition(self):
        lines = [old("Dec  1 03:12:45", f"message repeated 5 times: [ {fail()}]")]
        log = demo.scan(lines)
        self.assertEqual(len(log.failures[IP]), 5)
        self.assertEqual(log.understood, 1)
        self.assertEqual(verdict(lines), demo.ATTEMPT)

    def test_absurd_repeat_count_is_not_expanded(self):
        lines = [old("Dec  1 03:12:45", f"message repeated 999999999 times: [ {fail()}]")]
        log = demo.scan(lines)
        self.assertEqual((log.understood, len(log.unread)), (0, 1))

    def test_username_cannot_forge_a_repeat(self):
        user = "message repeated 50 times: [ Failed password for root"
        log = demo.scan([old("Dec  1 03:12:45", fail(user))])
        self.assertEqual(len(log.failures[IP]), 1)

    def test_year_rollover_keeps_order(self):
        lines = [old(f"Dec 31 23:59:5{i}", fail()) for i in range(5)]
        lines.append(old("Jan  1 00:00:05", ok()))
        self.assertEqual(verdict(lines), demo.COMPROMISE)

    def test_newer_file_concatenated_first_keeps_order(self):
        lines = [old("Jan  1 00:00:05", ok())]
        lines += [old(f"Dec 31 23:59:5{i}", fail()) for i in range(5)]
        self.assertEqual(verdict(lines), demo.COMPROMISE)

    def test_feb_29_and_impossible_dates_do_not_crash(self):
        lines = [old("Dec 31 23:00:00", fail()), old("Feb 29 01:00:00", fail()),
                 old("Foo  1 01:00:00", fail()), old("Feb 30 01:00:00", fail()),
                 iso("25:00:00Z", fail())]
        log = demo.scan(lines)
        self.assertEqual((log.understood, len(log.unread)), (2, 3))

    def test_invalid_user_is_seen_but_not_counted(self):
        lines = [old("Dec  1 03:12:45", f"Invalid user admin from {IP} port 1")] * 9
        log = demo.scan(lines)
        self.assertEqual((log.understood, len(log.unread), dict(log.failures)), (0, 9, {}))

    def test_sshd_auth_lines_are_reported_as_unread(self):
        log = demo.scan([iso("03:00:00Z", fail(), "sshd-auth")])
        self.assertEqual((log.understood, len(log.unread)), (0, 1))

    def test_control_characters_in_a_username_cannot_start_a_new_line(self):
        for separator in ("\r", "\x0c", "\u2028", "\x85"):
            user = f"x{separator}Dec  1 03:12:59 host sshd[1]: {ok('root')}"
            with self.subTest(repr(separator)):
                _, out = run_demo(old("Dec  1 03:12:45", fail(user)) + "\n")
                log = demo.scan(demo.split_lines(old("Dec  1 03:12:45", fail(user))))
                self.assertEqual(log.accepted, [])
                self.assertNotIn(separator, out)

    def test_crlf_log_is_read(self):
        log = demo.scan(demo.split_lines(old("Dec  1 03:12:45", fail()) + "\r\n"))
        self.assertEqual((log.lines, log.understood), (1, 1))

    def test_slow_source_with_many_failures_finishes_quickly(self):
        from datetime import datetime, timedelta

        base = datetime(2026, 1, 1)
        events = [(base + timedelta(minutes=10 * i), "root") for i in range(50_000)]
        self.assertIsNone(demo.first_alert(events))


class DemoHonestyTest(unittest.TestCase):
    def test_log_without_ssh_lines_is_never_ok(self):
        for text in ("hello\nworld\n", old("Dec  1 03:12:45", f"Invalid user a from {IP} port 1")):
            for expect_alert in (True, False):
                with self.subTest(text=text, expect_alert=expect_alert):
                    code, out = run_demo(text, expect_alert=expect_alert)
                    self.assertEqual(code, 1)
                    self.assertIn("COULD NOT EVALUATE", out)
                    self.assertNotIn("Demo OK", out)

    def test_unread_lines_are_counted_in_the_output(self):
        text = "\n".join([old("Dec  1 03:12:45", ok()),
                          old("Dec  1 03:12:46", f"Invalid user a from {IP} port 1")])
        code, out = run_demo(text, expect_alert=False)
        self.assertEqual(code, 0)
        self.assertIn("seen, not evaluated: 1", out)

    def test_terminal_output_has_no_escape_sequences(self):
        text = "\n".join(old(f"Dec  1 03:12:4{i}", fail("\x1b[2Jevil")) for i in range(5))
        code, out = run_demo(text)
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", out)
        self.assertIn("evil", out)


if __name__ == "__main__":
    unittest.main()
