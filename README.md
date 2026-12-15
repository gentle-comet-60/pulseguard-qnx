# PulseGuard

PulseGuard is a host-side checker for QNX Neutrino message-passing
server code. It runs on Linux, macOS or Windows, reads the C/C++
sources that target QNX SDP 8.0, and reports the source-level
mistakes QNX servers most often ship — before the code reaches `qcc`,
QEMU or hardware.

It needs no QNX SDP installation, no licence and no target, so it can
run in CI on any runner. Python 3.10+, no dependencies.

## Why these checks

In QNX Neutrino, a server creates a channel with `ChannelCreate()`
(or registers a name with `name_attach()`, which creates the channel)
and blocks in `MsgReceive()`. The return value, the rcvid, decides
what arrived:

- `rcvid > 0` — a client message. That client is blocked in
  `MsgSend()` until the server calls `MsgReply()` or `MsgError()`.
- `rcvid == 0` — a pulse. The buffer holds a `struct _pulse`, and
  there is no sender to reply to.
- `rcvid == -1` — an error.

Treating a pulse as a message, replying to rcvid 0, or forgetting to
reply at all are the classic first-server bugs, and none of them is
caught by the compiler. PulseGuard checks for them, plus unchecked
channel/connection creation, missing teardown, the interrupt-handler
form of `InterruptAttach()`, and missing Neutrino headers.

## Usage

```sh
python3 -m pulseguard examples/server.c
# 1 file(s) scanned, 0 error(s), 0 warning(s)

python3 -m pulseguard fixtures/bad_server.c
# fixtures/bad_server.c:9: error PG001: ChannelCreate() needs #include <sys/neutrino.h>
# fixtures/bad_server.c:11: error PG003: MsgReceive() result is never checked
#   for rcvid == 0; a pulse would be treated as a client message
# fixtures/bad_server.c:13: error PG008: MsgReply(0, ...) replies to a pulse
# ...

python3 -m pulseguard --rules          # list the checks
python3 -m pulseguard --json src/      # machine-readable findings
python3 -m pulseguard --fail-on-warning src/   # CI gate
```

Exit code is 1 when any error is found (or any warning with
`--fail-on-warning`), 2 for a missing path, 0 otherwise.

## Checks

| Rule | Severity | What it catches |
|---|---|---|
| PG001 | error | Neutrino kernel call without `<sys/neutrino.h>` |
| PG002 | warning | `name_attach`/`name_open` without `<sys/name.h>` |
| PG003 | error | `MsgReceive()` with no `rcvid == 0` pulse check |
| PG004 | error | `MsgReceive()` with no `MsgReply()`/`MsgError()` |
| PG005 | warning | `ChannelCreate`/`ConnectAttach`/`name_attach`/`name_open` result unchecked |
| PG006 | warning | Channel or name created but never torn down |
| PG007 | warning | `InterruptAttach()` handler form; prefer `InterruptAttachEvent()` |
| PG008 | error | `MsgReply()`/`MsgError()` to rcvid 0 (a pulse) |

Comments and string literals are stripped before checking, so calls
mentioned in prose do not trigger findings. The checker is
conservative: it reports patterns it can see in the source and makes
no claim about code it cannot parse. It is a complement to building
and testing on QNX, not a replacement.

## Example server

`examples/server.c` is a complete QNX SDP 8.0 message-passing server:
it registers the name `pulseguard-demo` with `name_attach()`, counts
pulses separately from messages, replies to every client, and detaches
the name on shutdown. PulseGuard reports no findings on it.
`fixtures/bad_server.c` is the same shape with the classic faults
left in, for demonstration and tests.

Build the example with the QNX SDP 8.0 toolchain (QNX Everywhere),
after sourcing the SDP environment:

```sh
cd examples
make server-x86_64      # qcc -Vgcc_ntox86_64, for QEMU x86_64
make server-aarch64le   # qcc -Vgcc_ntoaarch64le, for Raspberry Pi 5
```

## What is real, and what is not

Real and tested here: the checker, its eight rules, the CLI, JSON
output, CI exit codes, and the example and fixture sources. The test
suite has 100 tests and runs on the host. It covers every rule, each
kernel call with and without its header, the pulse check spellings
servers actually write (`rcvid == 0`, `!rcvid`, `rcvid <= 0`), replies
to a literal zero in decimal, octal and hex, comment and string
handling, directory scans, JSON output and the exit codes a CI job
would see:

```sh
python3 -m unittest discover -s tests -v
```

Not done: `examples/server.c` has not been compiled with `qcc`,
packed into an IFS image with `mkifs`, or run on QEMU or hardware.
QNX SDP 8.0 is obtained through a myQNX account and a licence form;
that account step was out of scope for this build, so the target
build is documented in `examples/Makefile` but unverified. PulseGuard
itself is a host tool and does not depend on the SDP.

## Layout

- `pulseguard/checker.py` — the rules and the source scanner
- `pulseguard/cli.py` — command line, JSON output, exit codes
- `examples/server.c`, `examples/Makefile` — QNX SDP 8.0 example
- `fixtures/bad_server.c` — faulty server for demonstration
- `tests/` — host test suite

## License

MIT. See `LICENSE`.
