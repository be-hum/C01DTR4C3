/* One TCP connection on 127.0.0.1:4444, handed to handle(). Shared by the fixtures that read from the network.
 * With MANY it goes on to the next connection, for programs that more than one person uses. */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

void handle(int fd);

int main(void) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(4444)};
    int one = 1, s = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 1))
        return 1;
#ifdef MANY
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c >= 0)
            handle(c);
        close(c);
    }
#else
    int c = accept(s, NULL, NULL);
    if (c < 0)
        return 1;
    handle(c);
    close(c);
    return 0;
#endif
}
