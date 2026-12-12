/*
 * Minimal QNX Neutrino message-passing server, written for QNX SDP 8.0.
 *
 * It registers the name "pulseguard-demo", then loops on MsgReceive().
 * Pulses (rcvid == 0) are counted and dropped; real messages are
 * answered with MsgReply(). This file is the clean example PulseGuard
 * checks: it produces no findings.
 *
 * Build with the QNX SDP 8.0 toolchain (see Makefile):
 *   qcc -Vgcc_ntox86_64    -o server server.c   (QEMU x86_64)
 *   qcc -Vgcc_ntoaarch64le -o server server.c   (Raspberry Pi 5)
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/name.h>
#include <sys/neutrino.h>

#define SERVER_NAME "pulseguard-demo"
#define MAX_MSG 256

static volatile sig_atomic_t stop_requested;

static void on_signal(int signo)
{
    (void)signo;
    stop_requested = 1;
}

int main(void)
{
    name_attach_t *attach;
    char msg[MAX_MSG];
    char reply[MAX_MSG];
    unsigned long messages = 0;
    unsigned long pulses = 0;

    attach = name_attach(NULL, SERVER_NAME, 0);
    if (attach == NULL) {
        perror("name_attach");
        return EXIT_FAILURE;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    printf("%s: listening on channel %d\n", SERVER_NAME, attach->chid);

    while (!stop_requested) {
        struct _msg_info info;
        int rcvid = MsgReceive(attach->chid, msg, sizeof(msg) - 1, &info);

        if (rcvid == -1) {
            if (errno == EINTR) {
                continue;
            }
            perror("MsgReceive");
            break;
        }
        if (rcvid == 0) {
            /* A pulse: no sender is blocked, so there is nobody to
             * reply to. Count it and wait for the next message. */
            pulses++;
            continue;
        }

        msg[sizeof(msg) - 1] = '\0';
        messages++;
        snprintf(reply, sizeof(reply),
                 "message %lu received (%lu pulses so far)",
                 messages, pulses);
        if (MsgReply(rcvid, EOK, reply, (int)strlen(reply) + 1) == -1) {
            perror("MsgReply");
        }
    }

    printf("%s: stopping after %lu messages, %lu pulses\n",
           SERVER_NAME, messages, pulses);
    name_detach(attach, 0);
    return EXIT_SUCCESS;
}
