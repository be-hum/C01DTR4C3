/* Calls with the data flow of known vulnerabilities (vh/ghidra/behaviours.py), each beside one that only looks like it. */
#include <stdarg.h>
#include "net.h"

struct msg { unsigned short want, have; char *text; };
static char *kept;
static char reply[256];

void say(const char *fmt, ...) { va_list a; va_start(a, fmt); vprintf(fmt, a); va_end(a); }

/* other_length */
void copy_wanted(char *out, struct msg *m) { memcpy(out, m->text, m->want); }
void copy_wrong_check(char *out, struct msg *m) { if (m->have < 64) memcpy(out, m->text, m->want); }
char *copy_sized(struct msg *m) { char *d = malloc(m->want + 1); memcpy(d, m->text, m->want); return d; }
/* size_math */
char *table(struct msg *m) { return malloc(m->want * m->have); }
char *one_more(struct msg *m) { return malloc(m->want + 1); }
/* send_length */
void echo(int fd, struct msg *m) { send(fd, m->text, m->want, 0); }
void echo_string(int fd, const char *s) { send(fd, s, strlen(s), 0); }
/* free_kept */
void drop(void) { free(kept); }
void drop_clear(void) { free(kept); kept = 0; }
void destroy(struct msg *m) { free(m->text); free(m); }
/* built_format */
void greet(const char *name) { char b[128]; snprintf(b, sizeof b, "hello %s", name); say(b); }
void greet_fixed(const char *name) { say("hello %s", name); }

void handle(int fd) {
    struct msg m = {0};
    char out[256], in[256];
    if (recv(fd, in, sizeof in, 0) < 4)
        return;
    memcpy(&m, in, 4);
    m.text = in + 4;
    copy_wanted(out, &m); copy_wrong_check(out, &m);
    kept = copy_sized(&m);
    strncpy(reply, table(&m), 8); strncat(reply, one_more(&m), 8);
    echo(fd, &m); echo_string(fd, reply);
    drop(); drop_clear();
    greet(m.text); greet_fixed(m.text);
    struct msg *h = calloc(1, sizeof *h); destroy(h);
}
