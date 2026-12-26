/* CWE-122: the same mistake with a 32-byte heap block. -DSAFE adds the check. */
#include "net.h"

int store(unsigned char *p) {
    unsigned len = p[1] << 8 | p[2];
    char *block = malloc(32);
#ifdef SAFE
    if (len > 32) {
        free(block);
        return -1;
    }
#endif
    memcpy(block, p + 3, len);
    char *next = malloc(4000);  /* the allocator notices here or at free */
    int r = block[0] + (next != NULL);
    free(block);
    free(next);
    return r;
}

void handle(int fd) {
    static unsigned char pkt[2048];
    if (recv(fd, pkt, sizeof pkt, 0) > 3)
        store(pkt);
}
