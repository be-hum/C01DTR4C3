/* CWE-22: sends files from the folder named in its configuration, also with ".." in the name. It does not start without the
 * configuration, nor without the server that the configuration names. As root_get it also wants to be root and needs a
 * library that no plain system has, like many a daemon. */
#define MANY
#include "net.h"
#include <dlfcn.h>

static char root[100];

__attribute__((constructor)) static void setup(void) {
#ifdef ROOT
    if (geteuid() != 0) {
        fputs("must be root\n", stderr);
        exit(4);
    }
    if (!dlopen("libyaml-0.so.2", RTLD_NOW)) {
        fprintf(stderr, "%s\n", dlerror());
        exit(5);
    }
#endif
    int port = 0, s = socket(AF_INET, SOCK_STREAM, 0);
    FILE *f = fopen("/etc/file_get.conf", "r");
    if (!f || fscanf(f, "root=%99s upstream=%d", root, &port) != 2) {
        fputs("cannot read /etc/file_get.conf\n", stderr);
        exit(2);
    }
    fclose(f);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (connect(s, (struct sockaddr *)&a, sizeof a)) {
        fputs("cannot reach upstream\n", stderr);
        exit(3);
    }
    close(s);
}

void handle(int fd) {
    char name[100], path[256], data[512];
    int n = recv(fd, name, sizeof name - 1, 0);
    if (n <= 0)
        return;
    name[n] = 0;
    name[strcspn(name, "\n")] = 0;
#ifdef SAFE
    if (strstr(name, ".."))
        return;
#endif
    snprintf(path, sizeof path, "%s/%s", root, name);
    FILE *f = fopen(path, "r");
    if (f) {
        write(fd, data, fread(data, 1, sizeof data, f));
        fclose(f);
    }
}
