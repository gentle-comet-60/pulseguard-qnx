"""Expanded parametrized cases: 50 distinct scenarios beyond the core suite.

Each table row becomes its own test method, so the runner count reflects
every case. Rows assert exact rule sets where the source is small enough
for that to be predictable, and membership where other rules also apply.
"""

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pulseguard.checker import check_source  # noqa: E402

NEUTRINO = "#include <sys/neutrino.h>\n"
NAME_HDR = "#include <sys/name.h>\n"
RECEIVE = (
    "void loop(int chid) {\n"
    "    char buf[64];\n"
    "    int rcvid = MsgReceive(chid, buf, sizeof(buf), NULL);\n"
    "    %s\n"
    "    MsgReply(rcvid, 0, buf, 1);\n"
    "}\n"
)


def rules(findings):
    return {f.rule for f in findings}


# (name, source, expected exact rule set) -- None means "PG001 is present"
# for the per-call header table, where companion rules vary by call.
KERNEL_CALLS = [
    ("channel_create", "ChannelCreate(0)"),
    ("connect_attach", "ConnectAttach(0, 0, 1, 0, 0)"),
    ("msg_send", "MsgSend(1, 0, 0, 0, 0, 0)"),
    ("msg_receive", "MsgReceive(1, 0, 0, 0)"),
    ("msg_reply", "MsgReply(1, 0, 0, 0)"),
    ("msg_error", "MsgError(1, 1)"),
    ("msg_send_pulse", "MsgSendPulse(1, 0, 0, 0)"),
    ("interrupt_attach", "InterruptAttach(1, handler, NULL, 0, 0)"),
    ("interrupt_attach_event", "InterruptAttachEvent(1, 0, 0)"),
    ("timer_create", "TimerCreate(0, NULL)"),
    ("channel_destroy", "ChannelDestroy(1)"),
    ("connect_detach", "ConnectDetach(1)"),
]

CASES = []
# PG001: every kernel call in the table needs the Neutrino header.
for name, call in KERNEL_CALLS:
    CASES.append((f"pg001_{name}_without_header",
                  f"void f(void) {{ {call}; }}\n", None))
# The same calls are quiet once the header is present (representative set).
for name, call in [("msg_send", "MsgSend(1, 0, 0, 0, 0, 0)"),
                   ("msg_send_pulse", "MsgSendPulse(1, 0, 0, 0)"),
                   ("timer_create", "TimerCreate(0, NULL)"),
                   ("connect_detach", "ConnectDetach(1)")]:
    CASES.append((f"pg001_{name}_with_header_is_quiet",
                  NEUTRINO + f"void f(void) {{ {call}; }}\n", set()))
# PG002: each name-service call needs a name header; detach/close are
# quiet with one and need no teardown of their own.
CASES += [
    ("pg002_name_attach_without_header",
     NEUTRINO + "void f(void) { name_attach_t *a = name_attach(NULL, \"s\", 0);"
                " if (!a) { return; } name_detach(a, 0); }\n", {"PG002"}),
    ("pg002_name_open_without_header",
     NEUTRINO + "void f(void) { int c = name_open(\"s\", 0);"
                " if (c == -1) { return; } name_close(c); }\n", {"PG002"}),
    ("pg002_name_detach_without_header",
     NEUTRINO + "void f(void) { name_detach(NULL, 0); }\n", {"PG002"}),
    ("pg002_name_close_without_header",
     NEUTRINO + "void f(void) { name_close(1); }\n", {"PG002"}),
    ("pg002_name_detach_with_header_is_quiet",
     NEUTRINO + NAME_HDR + "void f(void) { name_detach(NULL, 0); }\n", set()),
    ("pg002_name_close_with_header_is_quiet",
     NEUTRINO + NAME_HDR + "void f(void) { name_close(1); }\n", set()),
    # PG003: pulse-check spellings a server might reasonably use.
    ("pg003_pulse_check_without_spaces",
     NEUTRINO + RECEIVE % "if (rcvid==0) { return; }", set()),
    ("pg003_negated_rcvid_counts_as_pulse_check",
     NEUTRINO + RECEIVE % "if (!rcvid) { return; }", set()),
    ("pg003_rcvid_at_most_zero_counts_as_pulse_check",
     NEUTRINO + RECEIVE % "if (rcvid <= 0) { return; }", set()),
    ("pg003_rcvid_below_one_counts_as_pulse_check",
     NEUTRINO + RECEIVE % "if (rcvid < 1) { return; }", set()),
    ("pg003_positive_check_alone_still_flags",
     NEUTRINO + RECEIVE % "if (rcvid > 0) { }", {"PG003"}),
    ("pg003_pulse_check_in_comment_does_not_count",
     NEUTRINO + RECEIVE % "/* if (rcvid == 0) { return; } */", {"PG003"}),
    # PG004: one finding per file, and comments do not answer clients.
    ("pg004_two_receives_without_reply_report_once",
     NEUTRINO + "void loop(int chid) { char buf[64];"
                " int rcvid = MsgReceive(chid, buf, 64, NULL);"
                " if (rcvid == 0) { return; }"
                " rcvid = MsgReceive(chid, buf, 64, NULL); }\n", {"PG004"}),
    ("pg004_reply_in_line_comment_does_not_count",
     NEUTRINO + "void loop(int chid) { char buf[64];"
                " int rcvid = MsgReceive(chid, buf, 64, NULL);"
                " if (rcvid == 0) { return; }"
                " // MsgReply(rcvid, 0, buf, 1);\n}\n", {"PG004"}),
    ("pg004_reply_and_error_together_are_quiet",
     NEUTRINO + "void loop(int chid) { char buf[64];"
                " int rcvid = MsgReceive(chid, buf, 64, NULL);"
                " if (rcvid == 0) { return; }"
                " if (rcvid < 0) { MsgError(rcvid, 1); return; }"
                " MsgReply(rcvid, 0, buf, 1); }\n", set()),
    # PG005: who owns the failure check.
    ("pg005_returned_channel_create_hands_check_to_caller",
     NEUTRINO + "int f(void) { return ChannelCreate(0); }\n", {"PG006"}),
    ("pg005_void_cast_still_discards_result",
     NEUTRINO + "void f(void) { (void)ChannelCreate(0); ChannelDestroy(0); }\n",
     {"PG005"}),
    ("pg005_comparison_before_assignment_does_not_count",
     NEUTRINO + "void f(void) { int chid = 0; if (chid == -1) { return; }"
                " chid = ChannelCreate(0); ChannelDestroy(chid); }\n", {"PG005"}),
    ("pg005_comparison_of_other_variable_does_not_count",
     NEUTRINO + "void f(void) { int chid = ChannelCreate(0); int other = 0;"
                " if (other == -1) { return; } ChannelDestroy(chid); }\n",
     {"PG005"}),
    ("pg005_greater_or_equal_check_is_quiet",
     NEUTRINO + "void f(void) { int chid = ChannelCreate(0);"
                " if (chid >= 0) { ChannelDestroy(chid); } }\n", set()),
    ("pg005_greater_than_check_is_quiet",
     NEUTRINO + "void f(void) { int coid = ConnectAttach(0, 0, 1, 0, 0);"
                " if (coid > 0) { ConnectDetach(coid); } }\n", set()),
    # PG006: teardown coverage.
    ("pg006_channel_and_name_both_missing_teardown",
     NEUTRINO + NAME_HDR
     + "void f(void) { int chid = ChannelCreate(0); if (chid == -1) { return; }"
       " name_attach_t *a = name_attach(NULL, \"s\", 0); if (!a) { return; } }\n",
     {"PG006"}),
    ("pg006_teardown_in_comment_does_not_count",
     NEUTRINO + "void f(void) { int chid = ChannelCreate(0);"
                " if (chid == -1) { return; } /* ChannelDestroy(chid); */ }\n",
     {"PG006"}),
    ("pg006_checked_name_attach_without_detach_warns",
     NEUTRINO + NAME_HDR
     + "void f(void) { name_attach_t *a = name_attach(NULL, \"s\", 0);"
       " if (!a) { return; } }\n", {"PG006"}),
    # PG007 / PG008: spelling variants of the flagged calls.
    ("pg007_space_before_parenthesis_still_warns",
     NEUTRINO + "void f(void) { InterruptAttach (1, handler, NULL, 0, 0); }\n",
     {"PG007"}),
    ("pg008_similarly_named_functions_are_quiet",
     NEUTRINO + "void f(void) { MyMsgReply(0, 0, 0, 0);"
                " MsgReplyExtra(0, 0, 0, 0); }\n", set()),
    ("pg008_octal_zero_reply_is_an_error",
     NEUTRINO + "void f(void) { MsgReply(00, 0, 0, 0); }\n", {"PG008"}),
    ("pg008_hex_zero_reply_is_an_error",
     NEUTRINO + "void f(void) { MsgReply(0x0, 0, 0, 0); }\n", {"PG008"}),
    ("pg008_spaced_zero_reply_is_an_error",
     NEUTRINO + "void f(void) { MsgReply( 0 , 0, 0, 0); }\n", {"PG008"}),
    ("pg008_error_to_zero_without_second_argument",
     NEUTRINO + "void f(void) { MsgError(0); }\n", {"PG008"}),
    # Scanner: comments and strings must not hide or invent calls.
    ("scanner_string_with_comment_markers_then_real_call",
     NEUTRINO + "const char *s = \"// MsgReply(0, 0, 0, 0)\";\n"
                "void f(void) { MsgError(0, 1); }\n", {"PG008"}),
    ("scanner_quote_inside_block_comment",
     NEUTRINO + "/* \" */ void f(void) { MsgReply(0, 0, 0, 0); }\n", {"PG008"}),
    ("scanner_unterminated_string_recovers_next_line",
     NEUTRINO + "const char *s = \"oops;\n"
                "void f(void) { MsgReply(0, 0, 0, 0); }\n", {"PG008"}),
    ("scanner_crlf_line_endings",
     NEUTRINO.replace("\n", "\r\n")
     + "void f(void) {\r\n    MsgReply(0, 0, 0, 0);\r\n}\r\n", {"PG008"}),
]

assert len(CASES) == 50, len(CASES)
assert len({name for name, _, _ in CASES}) == 50


class ExpandedCases(unittest.TestCase):
    pass


def _make(source, expected):
    def test(self):
        findings = check_source("case.c", source)
        if expected is None:
            self.assertIn("PG001", rules(findings))
        else:
            self.assertEqual(rules(findings), expected)
        if expected == {"PG006"} and "name_attach" in source \
                and "ChannelCreate" in source:
            # Channel and name each owe a teardown finding.
            self.assertEqual(
                len([f for f in findings if f.rule == "PG006"]), 2)
    return test


for _name, _source, _expected in CASES:
    setattr(ExpandedCases, f"test_{_name}", _make(_source, _expected))


if __name__ == "__main__":
    unittest.main()
