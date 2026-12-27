/* A length travels through a structure: one function stores it, one compares it, one uses it, and a table call hides who
   runs the last. Following it takes more than the data flow of one argument. */
#include "net.h"

struct conn { char pad[0x120]; unsigned len; unsigned kind; char *data; };

void parse(struct conn *c, unsigned char *p) {
    c->len = p[1] << 8 | p[2];
    c->kind = p[0];
    c->data = (char *)p + 3;
}

int allowed(struct conn *c) {
    return c->len <= 32;
}

int copy(struct conn *c) {
    char out[32];
    memcpy(out, c->data, c->len);
    return out[0];
}

int skip(struct conn *c) {
    return c->kind;
}

static int (*const run[])(struct conn *) = { skip, copy };

void handle(int fd) {
    static struct conn c;
    static unsigned char pkt[2048];
    static unsigned long sums[8];
    if (recv(fd, pkt, sizeof pkt, 0) < 4)
        return;
    parse(&c, pkt);
    sums[c.kind & 7]++;
    if (c.kind == 1 || allowed(&c))
        run[c.kind & 1](&c);
}
