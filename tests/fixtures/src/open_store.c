/* CWE-125 in a store that keeps nobody apart: whoever knows a key may read its value, and LIST shows the keys it can print.
 * ECHO trusts the length in the request and sends back what lies behind the text: the latest entry, with its pointer. */
#define MANY
#include "net.h"

struct entry {
    char key[24], value[40];
    struct entry *next;
};
static struct {
    char text[64];
    struct entry last;
} mem;

void handle(int fd) {
    char line[256], key[24], out[128];
    int n = recv(fd, line, sizeof line - 1, 0), len;
    struct entry *e;
    if (n <= 0)
        return;
    line[n] = 0;
    if (sscanf(line, "SET %23s %39s", key, out) == 2) {
        if (!(e = malloc(sizeof *e)))
            return;
        *e = mem.last;
        strcpy(mem.last.key, key);
        strcpy(mem.last.value, out);
        mem.last.next = e;
        write(fd, "stored\n", 7);
    } else if (sscanf(line, "GET %23s", key) == 1) {
        for (e = &mem.last; e; e = e->next)
            if (!strcmp(e->key, key))
                write(fd, e->value, strlen(e->value));
    } else if (!strncmp(line, "LIST", 4)) {
        for (e = &mem.last; e; e = e->next)
            if (e->key[0] > ' ')
                write(fd, out, snprintf(out, sizeof out, "%s\n", e->key));
    } else if (sscanf(line, "ECHO %d %63s", &len, mem.text) == 2) {
#ifdef SAFE
        if (len < 0 || len > (int)strlen(mem.text))
            len = strlen(mem.text);
#endif
        write(fd, mem.text, len);
    }
}
