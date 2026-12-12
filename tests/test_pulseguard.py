import json
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pulseguard.checker import check_paths, check_source  # noqa: E402


def rules(findings):
    return {f.rule for f in findings}


class CheckerTests(unittest.TestCase):
    def test_clean_example_has_no_findings(self):
        report = check_paths([str(ROOT / "examples" / "server.c")])
        self.assertEqual(report.findings, [])
        self.assertEqual(report.exit_code(), 0)

    def test_bad_fixture_triggers_expected_rules(self):
        report = check_paths([str(ROOT / "fixtures" / "bad_server.c")])
        found = rules(report.findings)
        # No neutrino header, no pulse check, reply to rcvid 0,
        # unchecked ChannelCreate, channel never destroyed.
        self.assertTrue({"PG001", "PG003", "PG005", "PG006", "PG008"} <= found)
        self.assertEqual(report.exit_code(), 1)

    def test_receive_without_reply_is_an_error(self):
        src = """
        #include <sys/neutrino.h>
        void loop(int chid) {
            char buf[64];
            int rcvid = MsgReceive(chid, buf, sizeof(buf), NULL);
            if (rcvid == 0) { return; }
        }
        """
        self.assertIn("PG004", rules(check_source("x.c", src)))

    def test_checked_channel_create_is_quiet(self):
        src = """
        #include <sys/neutrino.h>
        int make(void) {
            int chid = ChannelCreate(0);
            if (chid == -1) { return -1; }
            ChannelDestroy(chid);
            return 0;
        }
        """
        self.assertEqual(check_source("x.c", src), [])

    def test_interrupt_attach_warns(self):
        src = """
        #include <sys/neutrino.h>
        void setup(void) { InterruptAttach(1, handler, NULL, 0, 0); }
        """
        findings = check_source("x.c", src)
        self.assertIn("PG007", rules(findings))
        self.assertEqual(findings[0].severity, "warning")

    def test_calls_in_comments_and_strings_are_ignored(self):
        src = """
        /* MsgReceive(chid, buf, 1, NULL); */
        const char *s = "ChannelCreate(0)";
        int main(void) { return 0; }
        """
        self.assertEqual(check_source("x.c", src), [])

    def test_name_calls_need_name_header(self):
        src = """
        #include <sys/neutrino.h>
        void f(void) {
            name_attach_t *a = name_attach(NULL, "svc", 0);
            if (a == NULL) { return; }
            name_detach(a, 0);
        }
        """
        self.assertIn("PG002", rules(check_source("x.c", src)))

    def test_line_numbers_are_reported(self):
        src = "#include <stdio.h>\n\nvoid f(void) { MsgReply(0, 0, 0, 0); }\n"
        findings = check_source("x.c", src)
        pg008 = [f for f in findings if f.rule == "PG008"]
        self.assertEqual(len(pg008), 1)
        self.assertEqual(pg008[0].line, 3)

    def test_cli_json_and_exit_codes(self):
        good = subprocess.run(
            [sys.executable, "-m", "pulseguard", "--json",
             str(ROOT / "examples" / "server.c")],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(good.returncode, 0)
        self.assertEqual(json.loads(good.stdout)["findings"], [])

        bad = subprocess.run(
            [sys.executable, "-m", "pulseguard",
             str(ROOT / "fixtures" / "bad_server.c")],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("PG003", bad.stdout)

    def test_cli_rules_listing(self):
        out = subprocess.run([sys.executable, "-m", "pulseguard", "--rules"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0)
        self.assertIn("PG008", out.stdout)


if __name__ == "__main__":
    unittest.main()
