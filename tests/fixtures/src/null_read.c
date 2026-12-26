/* CWE-476: a request without '=' makes the program read address 0. It dies, and nothing more can be done with it. */
#include "net.h"

void handle(int fd) {
    static char req[256];
    if (recv(fd, req, sizeof req - 1, 0) > 0) {
        char *value = strchr(req, '=');
        if (*value == '=')
            write(fd, "ok", 2);
    }
}
