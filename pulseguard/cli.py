"""PulseGuard command line: check QNX message-passing sources on the host."""

import argparse
import json
import sys

from . import __version__
from .checker import check_paths

RULES = """\
PG001  error    Neutrino kernel call without <sys/neutrino.h>
PG002  warning  name_attach/name_open without <sys/name.h>
PG003  error    MsgReceive() with no rcvid == 0 pulse check
PG004  error    MsgReceive() with no MsgReply()/MsgError()
PG005  warning  ChannelCreate/ConnectAttach/name_attach/name_open unchecked
PG006  warning  channel or name created but never torn down
PG007  warning  InterruptAttach() handler form; prefer InterruptAttachEvent()
PG008  error    MsgReply()/MsgError() to rcvid 0 (a pulse)
"""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="pulseguard",
        description="Host-side checks for QNX Neutrino message-passing "
                    "server code (QNX SDP 8.0). No SDP or target needed.")
    parser.add_argument("paths", nargs="*", help="source files or directories")
    parser.add_argument("--json", action="store_true",
                        help="emit findings as JSON")
    parser.add_argument("--fail-on-warning", action="store_true",
                        help="exit 1 on warnings as well as errors (for CI)")
    parser.add_argument("--rules", action="store_true",
                        help="list the checks and exit")
    parser.add_argument("--version", action="version",
                        version=f"pulseguard {__version__}")
    args = parser.parse_args(argv)

    if args.rules:
        print(RULES, end="")
        return 0
    if not args.paths:
        parser.error("give at least one source file or directory, or --rules")

    try:
        report = check_paths(args.paths)
    except FileNotFoundError as exc:
        print(f"pulseguard: no such file or directory: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({
            "files_scanned": report.files_scanned,
            "findings": [vars(f) for f in report.findings],
        }, indent=2))
    else:
        for finding in report.findings:
            print(finding.format())
        errors = len(report.errors)
        warnings = len(report.findings) - errors
        print(f"{report.files_scanned} file(s) scanned, "
              f"{errors} error(s), {warnings} warning(s)")
    return report.exit_code(fail_on_warning=args.fail_on_warning)


if __name__ == "__main__":
    raise SystemExit(main())
