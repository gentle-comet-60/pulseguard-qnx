"""Static checks for QNX Neutrino message-passing server code.

PulseGuard runs on the development host (Linux, macOS or Windows)
and reads C/C++ sources that target QNX SDP 8.0. It does not need
the SDP, a licence, or a target: it checks the source-level rules
that QNX servers most often get wrong, before the code ever reaches
qcc or QEMU.

The rules come from the QNX Neutrino message-passing model:

- A server creates a channel with ChannelCreate() (or name_attach()
  / resmgr_attach(), which create one for it) and blocks in
  MsgReceive(). MsgReceive() returns an rcvid. When a pulse arrives
  the rcvid is 0 and the buffer holds a struct _pulse instead of a
  client message. Replying to rcvid 0, or treating a pulse as a
  message, is a bug.
- Every real message (rcvid > 0) must be answered with MsgReply()
  or MsgError(); a client blocked in MsgSend() stays blocked until
  one of them runs.
- ChannelCreate(), ConnectAttach(), name_attach() and name_open()
  return -1 / NULL on failure and must be checked before use.
- A channel or name registration that is created should be torn
  down (ChannelDestroy(), name_detach(), name_close(),
  ConnectDetach()) so restarts do not leak namespace entries.
- InterruptAttach() handlers run in interrupt context; the event
  form, InterruptAttachEvent(), is the safer default for new code.
- Code that calls Neutrino kernel calls needs <sys/neutrino.h>;
  name_attach()/name_open() need <sys/name.h> (via <sys/iofunc.h>
  in resource-manager code, or <sys/name.h> directly).

Each finding carries a rule id, file, line and a plain explanation.
The checker is deliberately conservative: it reports patterns it can
see in the source and says nothing about code it cannot parse.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

KERNEL_CALLS = (
    "ChannelCreate", "ConnectAttach", "MsgSend", "MsgReceive",
    "MsgReply", "MsgError", "MsgSendPulse", "InterruptAttach",
    "InterruptAttachEvent", "TimerCreate", "ChannelDestroy",
    "ConnectDetach",
)
NAME_CALLS = ("name_attach", "name_open", "name_detach", "name_close")


@dataclass
class Finding:
    rule: str
    severity: str  # "error" or "warning"
    path: str
    line: int
    message: str

    def format(self) -> str:
        return f"{self.path}:{self.line}: {self.severity} {self.rule}: {self.message}"


@dataclass
class Report:
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "error"]

    def exit_code(self, fail_on_warning: bool = False) -> int:
        if self.errors:
            return 1
        if fail_on_warning and self.findings:
            return 1
        return 0


def _strip_comments_and_strings(text: str) -> str:
    """Blank out comments and string/char literals, keeping line numbers."""
    out = []
    i, n = 0, len(text)
    state = "code"
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line_comment"; out.append("  "); i += 2; continue
            if c == "/" and nxt == "*":
                state = "block_comment"; out.append("  "); i += 2; continue
            if c == '"':
                state = "string"; out.append(" "); i += 1; continue
            if c == "'":
                state = "char"; out.append(" "); i += 1; continue
            out.append(c); i += 1; continue
        if state == "line_comment":
            if c == "\n":
                state = "code"; out.append(c)
            else:
                out.append(" ")
            i += 1; continue
        if state == "block_comment":
            if c == "*" and nxt == "/":
                state = "code"; out.append("  "); i += 2; continue
            out.append("\n" if c == "\n" else " "); i += 1; continue
        # string or char literal
        quote = '"' if state == "string" else "'"
        if c == "\\":
            out.append("  "); i += 2; continue
        if c == quote or c == "\n":
            state = "code"; out.append(c if c == "\n" else " "); i += 1; continue
        out.append(" "); i += 1
    return "".join(out)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _calls(code: str, name: str) -> list[int]:
    return [m.start() for m in re.finditer(rf"\b{name}\s*\(", code)]


def check_source(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    code = _strip_comments_and_strings(text)

    def add(rule, severity, index, message):
        findings.append(Finding(rule, severity, path, _line_of(code, index), message))

    used_kernel = [c for c in KERNEL_CALLS if _calls(code, c)]
    used_name = [c for c in NAME_CALLS if _calls(code, c)]

    # PG001: Neutrino kernel calls without <sys/neutrino.h>
    if used_kernel and "sys/neutrino.h" not in text:
        idx = _calls(code, used_kernel[0])[0]
        add("PG001", "error", idx,
            f"{used_kernel[0]}() needs #include <sys/neutrino.h>")

    # PG002: name services without a name header
    if used_name and "sys/name.h" not in text and "sys/iofunc.h" not in text:
        idx = _calls(code, used_name[0])[0]
        add("PG002", "warning", idx,
            f"{used_name[0]}() needs #include <sys/name.h> "
            "(or <sys/iofunc.h> in resource-manager code)")

    receives = _calls(code, "MsgReceive")
    # PG003: MsgReceive with no rcvid == 0 pulse check anywhere in file
    if receives and not re.search(
            r"\brcvid\s*==\s*0\b|\b0\s*==\s*rcvid\b|!\s*rcvid\b"
            r"|\brcvid\s*<=\s*0\b|\brcvid\s*<\s*1\b|\b0\s*>=\s*rcvid\b", code):
        add("PG003", "error", receives[0],
            "MsgReceive() result is never checked for rcvid == 0; "
            "a pulse would be treated as a client message")

    # PG004: messages received but never replied to or errored
    if receives and not _calls(code, "MsgReply") and not _calls(code, "MsgError"):
        add("PG004", "error", receives[0],
            "MsgReceive() with no MsgReply()/MsgError() in the file; "
            "clients blocked in MsgSend() would never be released")

    # PG005: unchecked ChannelCreate / ConnectAttach / name_attach / name_open
    for fn, fail in (("ChannelCreate", "-1"), ("ConnectAttach", "-1"),
                     ("name_attach", "NULL"), ("name_open", "-1")):
        for idx in _calls(code, fn):
            stmt_start = max(code.rfind(";", 0, idx), code.rfind("{", 0, idx),
                             code.rfind("}", 0, idx)) + 1
            stmt = code[stmt_start:idx]
            # Assigned to a variable, or used directly in a condition?
            assigned = re.search(r"([A-Za-z_]\w*)\s*=\s*$", stmt.strip() + " ") \
                or re.search(r"([A-Za-z_]\w*)\s*=\s*$", stmt)
            in_condition = re.search(r"\b(if|while)\s*\([^)]*$", stmt)
            if in_condition:
                continue
            if re.search(r"\breturn\s*$", stmt):
                continue  # handed to the caller, who owns the check
            if not assigned:
                add("PG005", "warning", idx,
                    f"{fn}() return value is discarded; it returns {fail} on failure")
                continue
            var = assigned.group(1)
            rest = code[idx:]
            if not re.search(rf"\b{re.escape(var)}\s*(==|!=|<|>)", rest) \
                    and not re.search(rf"!\s*{re.escape(var)}\b", rest):
                add("PG005", "warning", idx,
                    f"{fn}() result in '{var}' is never compared against {fail}")

    # PG006: channel/name created but never torn down
    if _calls(code, "ChannelCreate") and not _calls(code, "ChannelDestroy") \
            and not _calls(code, "name_detach"):
        add("PG006", "warning", _calls(code, "ChannelCreate")[0],
            "ChannelCreate() with no ChannelDestroy()/name_detach() in the file")
    if _calls(code, "name_attach") and not _calls(code, "name_detach"):
        add("PG006", "warning", _calls(code, "name_attach")[0],
            "name_attach() with no name_detach() in the file")
    if _calls(code, "ConnectAttach") and not _calls(code, "ConnectDetach") \
            and not _calls(code, "name_close"):
        add("PG006", "warning", _calls(code, "ConnectAttach")[0],
            "ConnectAttach() with no ConnectDetach()/name_close() in the file")

    # PG007: InterruptAttach (handler form) instead of the event form
    for idx in _calls(code, "InterruptAttach"):
        add("PG007", "warning", idx,
            "InterruptAttach() runs a handler in interrupt context; "
            "prefer InterruptAttachEvent() unless a handler is required")

    # PG008: MsgReply/MsgError to a literal 0 rcvid (a pulse)
    for m in re.finditer(
            r"\b(MsgReply|MsgError)\s*\(\s*(?:0[xX]0+|0+)[uUlL]*\s*[,)]", code):
        add("PG008", "error", m.start(),
            f"{m.group(1)}(0, ...) replies to a pulse; pulses have no sender to reply to")

    findings.sort(key=lambda f: (f.line, f.rule))
    return findings


SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"}


def check_paths(paths: list[str]) -> Report:
    report = Report()
    files: list[Path] = []
    for p in paths:
        path = Path(p)
        if path.is_dir():
            files.extend(sorted(f for f in path.rglob("*")
                                  if f.suffix in SOURCE_SUFFIXES))
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(p)
    for f in files:
        report.files_scanned += 1
        report.findings.extend(
            check_source(str(f), f.read_text(encoding="utf-8", errors="replace")))
    return report
