# Build the example server with the QNX SDP 8.0 toolchain.
# Requires a QNX SDP 8.0 installation (QNX Everywhere) with its
# environment sourced, e.g. `source ~/qnx800/qnxsdp-env.sh`.
# PulseGuard itself needs none of this; it checks sources on the host.

QCC ?= qcc

# QEMU x86_64 target
server-x86_64: server.c
	$(QCC) -Vgcc_ntox86_64 -Wall -Wextra -O2 -o $@ server.c

# Raspberry Pi 5 (aarch64le) target
server-aarch64le: server.c
	$(QCC) -Vgcc_ntoaarch64le -Wall -Wextra -O2 -o $@ server.c

check:
	python3 -m pulseguard examples/server.c

clean:
	rm -f server-x86_64 server-aarch64le

.PHONY: check clean
