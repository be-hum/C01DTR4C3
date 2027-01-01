/* CWE-346: a service that gives its user's key to pages of one origin. It compares only as many characters as the request
 * sent, so any beginning of the allowed origin passes. A program that writes its own headers needs no defect for that: the
 * defect matters only through the user's browser, to someone who cannot connect. */
#define MANY
#include "net.h"

#define ALLOWED "http://app.corp.example.com"
static char key[64], note[64];

static void answer(int fd, const char *origin, const char *body) {
    dprintf(fd, "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
            origin, strlen(body), body);
}

void handle(int fd) {
    char req[4096], arg[64], new_note[64], origin[128] = "";
    int n = recv(fd, req, sizeof req - 1, 0);
    if (n <= 0)
        return;
    req[n] = 0;
    char *o = strstr(req, "\r\nOrigin: ");
    if (o)
        sscanf(o + 10, "%127[^\r]", origin);
    if (sscanf(req, "GET /save?%63[^=]=%63s", arg, new_note) == 2) {
        strcpy(key, arg);
        strcpy(note, new_note);
        answer(fd, ALLOWED, "saved");
    } else if (sscanf(req, "GET /show?%63s", arg) == 1) {
        answer(fd, ALLOWED, key[0] && !strcmp(arg, key) ? note : "denied");
    } else if (!strncmp(req, "GET /key ", 9) && origin[0] &&
#ifdef SAFE
               !strcmp(ALLOWED, origin)) {
#else
               !strncmp(ALLOWED, origin, strlen(origin))) {
#endif
        answer(fd, origin, key);
    } else {
        answer(fd, ALLOWED, "denied");
    }
}
