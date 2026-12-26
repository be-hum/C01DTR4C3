/* Copies for the order of the queue (vh/nodes/flow.py). Each function is one case, named after what it shows. */
#include "net.h"

char *close_gap(char *p) {  /* moves the rest of the string one to the left: stays inside it */
    memmove(p, p + 1, strlen(p));
    return p;
}

char *open_gap(char *p) {  /* moves it to the right: one byte more than the string had */
    memmove(p + 1, p, strlen(p) + 1);
    return p;
}

char *own_copy(const char *s) {  /* allocated from the length that is copied */
    size_t n = strlen(s);
    char *d = malloc(n + 1);
    memcpy(d, s, n + 1);
    return d;
}

int from_input(int fd, char *out) {  /* the length is what recv returned */
    char pkt[512];
    int n = recv(fd, pkt, sizeof pkt, 0);
    if (n == 0)
        return 0;
    memcpy(out, pkt, n);
    return n;
}

void constant(char *out) { memcpy(out, "greeting", 9); }

char greet(void) {  /* constant text to the start of its own buffer */
    char buf[16];
    memcpy(buf, "greeting", 9);
    return buf[0];
}

struct part { char *text; int n; };

void fill(int fd, struct part *p) { recv(fd, &p->n, sizeof p->n, 0); }

char filled(int fd, char *text) {  /* the length starts as a constant, then a helper overwrites it */
    struct part p = {text, 4};
    char buf[16];
    fill(fd, &p);
    memcpy(buf, p.text, p.n);
    return buf[0];
}

void handle(int fd) {
    char out[1024], text[64] = "a string";
    if (from_input(fd, out) > 0)
        puts(own_copy(open_gap(close_gap(text))));
    constant(out);
    greet();
    filled(fd, out);
}
