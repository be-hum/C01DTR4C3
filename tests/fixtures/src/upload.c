/* Stores "<path>\n<content>" in a file, as an upload does. It never runs a command, so a marker file it leaves must
   not count as command execution (the misjudged uftpd 2.10 path). */
#include "net.h"

void handle(int fd) {
    static char req[2048];
    long n = recv(fd, req, sizeof req - 1, 0);
    char *nl = n > 0 ? strchr(req, '\n') : NULL;
    if (nl == NULL)
        return;
    *nl++ = 0;
    FILE *f = fopen(req, "w");
    if (f != NULL) {
        fwrite(nl, 1, req + n - nl, f);
        fclose(f);
    }
}
