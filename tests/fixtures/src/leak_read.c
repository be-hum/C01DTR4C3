/* CWE-125: a note server. ECHO trusts the length in the request and sends back what lies behind the text, which is another
 * user's password. The note itself is only shown to who knows that password. */
#define MANY
#include "net.h"

static struct {
    char text[64];
    char pass[32];
} mem;
static char note[64];

static int serve(int fd) {
    char line[256], pass[32];
    int n = recv(fd, line, sizeof line - 1, 0), len;
    if (n <= 0)
        return n;
    line[n] = 0;
    if (sscanf(line, "SAVE %31s %63s", mem.pass, note) == 2)
        return write(fd, "saved\n", 6);
    if (sscanf(line, "SHOW %31s", pass) == 1) {
        if (!mem.pass[0] || strcmp(pass, mem.pass))
            return write(fd, "denied\n", 7);
        return write(fd, note, strlen(note));
    }
    if (sscanf(line, "ECHO %d %63s", &len, mem.text) == 2) {
#ifdef SAFE
        if (len < 0 || len > (int)strlen(mem.text))
            len = strlen(mem.text);
#endif
        return write(fd, mem.text, len);
    }
    return write(fd, "?\n", 2);
}

void handle(int fd) {
    while (serve(fd) > 0)
        ;
}
