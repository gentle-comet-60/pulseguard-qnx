/* Deliberately faulty QNX server used to exercise PulseGuard.
 * It is not meant to be built or run. */
#include <stdio.h>
#include <string.h>

int main(void)
{
    char msg[128];
    int chid = ChannelCreate(0);
    for (;;) {
        int rcvid = MsgReceive(chid, msg, sizeof(msg), NULL);
        printf("got: %s\n", msg);
        MsgReply(0, 0, "ok", 3);
        (void)rcvid;
    }
    return 0;
}
