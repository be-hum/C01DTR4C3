/* Run by root now and then: moves notes that users drop into a folder of the users to its log there. It follows a link that lies
 * in place of the log, so a user writes to any file of root's (CWE-59). SAFE: O_NOFOLLOW. */
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#ifdef SAFE
#define HOW O_NOFOLLOW
#else
#define HOW 0
#endif

int main(void)
{
    char buf[4096];
    int in = open("/var/spool/tidy/note", O_RDONLY | O_NOFOLLOW);
    if (in < 0)
        return 0; /* nothing to do */
    ssize_t n = read(in, buf, sizeof buf);
    int out = open("/var/spool/tidy/log", O_WRONLY | O_CREAT | O_APPEND | HOW, 0644);
    if (out < 0) {
        perror("log");
        return 1;
    }
    if (n > 0 && write(out, buf, n) != n)
        return 1;
    unlink("/var/spool/tidy/note");
    return 0;
}
