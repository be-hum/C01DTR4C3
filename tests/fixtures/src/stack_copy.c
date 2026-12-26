/* CWE-121: the length in the packet decides how much goes into a 64-byte stack buffer. -DSAFE adds the check. */
#include "net.h"

int parse_tlv(unsigned char *p) {
    char buf[64];
    unsigned len = p[1] << 8 | p[2];
#ifdef SAFE
    if (len > sizeof buf)
        return -1;
#endif
    memcpy(buf, p + 3, len);
    return buf[0];
}

void handle(int fd) {
    unsigned char pkt[2048];
    if (recv(fd, pkt, sizeof pkt, 0) > 3)
        parse_tlv(pkt);
}
