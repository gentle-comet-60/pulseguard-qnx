import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pulseguard.checker import Finding, Report, check_paths, check_source  # noqa: E402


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


NEUTRINO = "#include <sys/neutrino.h>\n"
NAME_HDR = "#include <sys/name.h>\n"


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "pulseguard", *args],
        cwd=ROOT, capture_output=True, text=True)


class HeaderRuleTests(unittest.TestCase):
    def test_pg001_msg_send_without_header(self):
        findings = check_source("x.c", "void f(void) { MsgSend(1, 0, 0, 0, 0, 0); }\n")
        self.assertIn("PG001", rules(findings))
        self.assertIn("MsgSend", findings[0].message)


    def test_pg001_interrupt_event_without_header_but_no_pg007(self):
        src = "void f(void) { InterruptAttachEvent(1, 0, 0); }\n"
        found = rules(check_source("x.c", src))
        self.assertIn("PG001", found)
        self.assertNotIn("PG007", found)

    def test_pg002_name_open_without_name_header(self):
        src = NEUTRINO + """
        void f(void) {
            int coid = name_open("svc", 0);
            if (coid == -1) { return; }
            name_close(coid);
        }
        """
        self.assertIn("PG002", rules(check_source("x.c", src)))

    def test_pg002_iofunc_header_satisfies_name_calls(self):
        src = NEUTRINO + "#include <sys/iofunc.h>\n" + """
        void f(void) {
            name_attach_t *a = name_attach(NULL, "svc", 0);
            if (a == NULL) { return; }
            name_detach(a, 0);
        }
        """
        self.assertEqual(check_source("x.c", src), [])


class ReceiveRuleTests(unittest.TestCase):
    def test_pg003_reversed_pulse_check_is_accepted(self):
        src = NEUTRINO + """
        void loop(int chid) {
            char buf[64];
            int rcvid = MsgReceive(chid, buf, sizeof(buf), NULL);
            if (0 == rcvid) { return; }
            MsgReply(rcvid, 0, buf, 1);
        }
        """
        self.assertEqual(check_source("x.c", src), [])

    def test_pg003_error_check_alone_does_not_cover_pulses(self):
        src = NEUTRINO + """
        void loop(int chid) {
            char buf[64];
            int rcvid = MsgReceive(chid, buf, sizeof(buf), NULL);
            if (rcvid == -1) { return; }
            MsgReply(rcvid, 0, buf, 1);
        }
        """
        self.assertEqual(rules(check_source("x.c", src)), {"PG003"})

    def test_pg004_msg_error_alone_satisfies_reply_rule(self):
        src = NEUTRINO + """
        void loop(int chid) {
            char buf[64];
            int rcvid = MsgReceive(chid, buf, sizeof(buf), NULL);
            if (rcvid == 0) { return; }
            MsgError(rcvid, 1);
        }
        """
        self.assertEqual(check_source("x.c", src), [])

    def test_pg004_reply_in_comment_does_not_satisfy(self):
        src = NEUTRINO + """
        void loop(int chid) {
            char buf[64];
            int rcvid = MsgReceive(chid, buf, sizeof(buf), NULL);
            if (rcvid == 0) { return; }
            /* MsgReply(rcvid, 0, buf, 1); */
        }
        """
        self.assertIn("PG004", rules(check_source("x.c", src)))

    def test_pg004_reply_in_string_does_not_satisfy(self):
        src = NEUTRINO + """
        const char *hint = "call MsgReply(rcvid, 0, buf, 1) here";
        void loop(int chid) {
            char buf[64];
            int rcvid = MsgReceive(chid, buf, sizeof(buf), NULL);
            if (rcvid == 0) { return; }
        }
        """
        self.assertIn("PG004", rules(check_source("x.c", src)))


class UncheckedResultTests(unittest.TestCase):
    def test_pg005_discarded_channel_create_warns(self):
        src = NEUTRINO + "void f(void) { ChannelCreate(0); ChannelDestroy(0); }\n"
        found = rules(check_source("x.c", src))
        self.assertIn("PG005", found)
        self.assertNotIn("PG006", found)

    def test_pg005_discarded_connect_attach_warns(self):
        src = NEUTRINO + "void f(void) { ConnectAttach(0, 0, 1, 0, 0); ConnectDetach(0); }\n"
        self.assertIn("PG005", rules(check_source("x.c", src)))

    def test_pg005_discarded_name_attach_warns(self):
        src = NEUTRINO + NAME_HDR + 'void f(void) { name_attach(NULL, "svc", 0); name_detach(NULL, 0); }\n'
        self.assertEqual(rules(check_source("x.c", src)), {"PG005"})

    def test_pg005_discarded_name_open_warns(self):
        src = NEUTRINO + NAME_HDR + 'void f(void) { name_open("svc", 0); name_close(0); }\n'
        self.assertIn("PG005", rules(check_source("x.c", src)))

    def test_pg005_assigned_but_never_compared_warns(self):
        src = NEUTRINO + """
        void f(void) {
            int chid = ChannelCreate(0);
            ChannelDestroy(chid);
        }
        """
        findings = check_source("x.c", src)
        self.assertEqual(rules(findings), {"PG005"})
        self.assertIn("chid", findings[0].message)

    def test_pg005_not_equal_check_is_quiet(self):
        src = NEUTRINO + """
        void f(void) {
            int chid = ChannelCreate(0);
            if (chid != -1) { ChannelDestroy(chid); }
        }
        """
        self.assertEqual(check_source("x.c", src), [])

    def test_pg005_less_than_zero_check_is_quiet(self):
        src = NEUTRINO + """
        void f(void) {
            int chid = ChannelCreate(0);
            if (chid < 0) { return; }
            ChannelDestroy(chid);
        }
        """
        self.assertEqual(check_source("x.c", src), [])

    def test_pg005_negation_check_is_quiet(self):
        src = NEUTRINO + NAME_HDR + """
        void f(void) {
            name_attach_t *a = name_attach(NULL, "svc", 0);
            if (!a) { return; }
            name_detach(a, 0);
        }
        """
        self.assertEqual(check_source("x.c", src), [])

    def test_pg005_call_inside_if_condition_is_quiet(self):
        src = NEUTRINO + """
        void f(void) {
            if (ChannelCreate(0) == -1) { return; }
            ChannelDestroy(0);
        }
        """
        self.assertEqual(check_source("x.c", src), [])

    def test_pg005_call_inside_while_condition_is_quiet(self):
        src = NEUTRINO + """
        void f(void) {
            int coid;
            while ((coid = ConnectAttach(0, 0, 1, 0, 0)) == -1) { break; }
            ConnectDetach(coid);
        }
        """
        self.assertEqual(check_source("x.c", src), [])


class TeardownAndInterruptTests(unittest.TestCase):
    def test_pg006_checked_channel_without_destroy_warns(self):
        src = NEUTRINO + """
        void f(void) {
            int chid = ChannelCreate(0);
            if (chid == -1) { return; }
        }
        """
        findings = check_source("x.c", src)
        self.assertEqual(rules(findings), {"PG006"})
        self.assertEqual(findings[0].severity, "warning")

    def test_pg006_name_detach_satisfies_channel_teardown(self):
        src = NEUTRINO + NAME_HDR + """
        void f(void) {
            int chid = ChannelCreate(0);
            if (chid == -1) { return; }
            name_detach(NULL, 0);
        }
        """
        self.assertEqual(check_source("x.c", src), [])

    def test_pg006_connect_without_detach_warns(self):
        src = NEUTRINO + """
        void f(void) {
            int coid = ConnectAttach(0, 0, 1, 0, 0);
            if (coid == -1) { return; }
        }
        """
        self.assertEqual(rules(check_source("x.c", src)), {"PG006"})

    def test_pg006_name_close_satisfies_connect_teardown(self):
        src = NEUTRINO + NAME_HDR + """
        void f(void) {
            int coid = ConnectAttach(0, 0, 1, 0, 0);
            if (coid == -1) { return; }
            name_close(coid);
        }
        """
        self.assertEqual(check_source("x.c", src), [])

    def test_pg007_each_interrupt_attach_warns(self):
        src = NEUTRINO + """
        void f(void) {
            InterruptAttach(1, handler, NULL, 0, 0);
            InterruptAttach(2, handler, NULL, 0, 0);
        }
        """
        findings = [f for f in check_source("x.c", src) if f.rule == "PG007"]
        self.assertEqual(len(findings), 2)
        self.assertLess(findings[0].line, findings[1].line)

    def test_pg007_interrupt_attach_event_is_quiet(self):
        src = NEUTRINO + "void f(void) { InterruptAttachEvent(1, 0, 0); }\n"
        self.assertEqual(check_source("x.c", src), [])


class PulseReplyTests(unittest.TestCase):
    def test_pg008_msg_error_to_zero_is_an_error(self):
        src = NEUTRINO + "void f(void) { MsgError(0, 1); }\n"
        findings = check_source("x.c", src)
        self.assertEqual(rules(findings), {"PG008"})
        self.assertEqual(findings[0].severity, "error")


    def test_pg008_each_zero_reply_is_reported(self):
        src = NEUTRINO + """
        void f(void) {
            MsgReply(0, 0, 0, 0);
            MsgError(0, 1);
        }
        """
        findings = [f for f in check_source("x.c", src) if f.rule == "PG008"]
        self.assertEqual(len(findings), 2)


class ScannerTests(unittest.TestCase):
    def test_block_comment_keeps_line_numbers(self):
        src = (
            NEUTRINO
            + "/*\n"
            + "   MsgReply(0, 0, 0, 0);\n"
            + "*/\n"
            + "void f(void) { MsgReply(0, 0, 0, 0); }\n"
        )
        findings = [f for f in check_source("x.c", src) if f.rule == "PG008"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 5)

    def test_escaped_quote_does_not_leak_string_contents(self):
        src = NEUTRINO + 'const char *s = "a\\" MsgReply(0, 0, 0, 0)";\n'
        src += "int main(void) { return 0; }\n"
        self.assertEqual(check_source("x.c", src), [])

    def test_findings_sorted_by_line_then_rule(self):
        src = (
            "void f(void) { MsgReply(0, 0, 0, 0); }\n"
            "void g(void) { InterruptAttach(1, handler, NULL, 0, 0); }\n"
        )
        got = [(f.line, f.rule) for f in check_source("x.c", src)]
        self.assertEqual(got, [(1, "PG001"), (1, "PG008"), (2, "PG007")])

    def test_finding_format_names_path_line_severity_rule(self):
        finding = Finding("PG003", "error", "src/server.c", 12, "pulse check missing")
        self.assertEqual(
            finding.format(),
            "src/server.c:12: error PG003: pulse check missing")

    def test_report_exit_code_for_warnings(self):
        warning = Finding("PG006", "warning", "x.c", 1, "no teardown")
        report = Report(files_scanned=1, findings=[warning])
        self.assertEqual(report.errors, [])
        self.assertEqual(report.exit_code(), 0)
        self.assertEqual(report.exit_code(fail_on_warning=True), 1)
        report.findings.append(Finding("PG008", "error", "x.c", 2, "pulse reply"))
        self.assertEqual(report.exit_code(), 1)


class PathAndCliTests(unittest.TestCase):
    def test_check_paths_walks_directories_and_filters_suffixes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "sub").mkdir()
            (root / "clean.c").write_text(
                NEUTRINO
                + "void f(void) { int chid = ChannelCreate(0);"
                  " if (chid == -1) { return; } ChannelDestroy(chid); }\n")
            (root / "sub" / "bad.hpp").write_text(
                NEUTRINO + "void g(void) { MsgReply(0, 0, 0, 0); }\n")
            (root / "notes.txt").write_text("MsgReply(0, 0, 0, 0);\n")
            (root / "script.py").write_text("MsgReply(0, 0, 0, 0)\n")
            report = check_paths([str(root)])
        self.assertEqual(report.files_scanned, 2)
        self.assertEqual(rules(report.findings), {"PG008"})

    def test_check_paths_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            check_paths([str(ROOT / "no-such-file.c")])

    def test_check_paths_tolerates_non_utf8_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "odd.c"
            path.write_bytes(
                b"#include <sys/neutrino.h>\n// \xff\xfe\n"
                b"void f(void) { MsgReply(0, 0, 0, 0); }\n")
            report = check_paths([str(path)])
        self.assertEqual(rules(report.findings), {"PG008"})

    def test_cli_missing_path_exits_two(self):
        out = run_cli(str(ROOT / "no-such-file.c"))
        self.assertEqual(out.returncode, 2)
        self.assertIn("no such file or directory", out.stderr)

    def test_cli_fail_on_warning_gates_warning_only_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "warn.c"
            path.write_text(
                NEUTRINO
                + "void f(void) { int chid = ChannelCreate(0);"
                  " if (chid == -1) { return; } }\n")
            plain = run_cli(str(path))
            gated = run_cli("--fail-on-warning", str(path))
        self.assertEqual(plain.returncode, 0)
        self.assertIn("PG006", plain.stdout)
        self.assertEqual(gated.returncode, 1)

    def test_cli_json_finding_fields(self):
        out = run_cli("--json", str(ROOT / "fixtures" / "bad_server.c"))
        self.assertEqual(out.returncode, 1)
        data = json.loads(out.stdout)
        self.assertEqual(data["files_scanned"], 1)
        pg008 = [f for f in data["findings"] if f["rule"] == "PG008"]
        self.assertEqual(len(pg008), 1)
        self.assertEqual(pg008[0]["severity"], "error")
        self.assertIsInstance(pg008[0]["line"], int)
        self.assertTrue(pg008[0]["message"])
        self.assertTrue(pg008[0]["path"].endswith("bad_server.c"))

    def test_cli_version(self):
        out = run_cli("--version")
        self.assertEqual(out.returncode, 0)
        self.assertIn("pulseguard", out.stdout)

    def test_cli_no_paths_is_a_usage_error(self):
        out = run_cli()
        self.assertEqual(out.returncode, 2)
        self.assertIn("give at least one source file", out.stderr)


if __name__ == "__main__":
    unittest.main()
