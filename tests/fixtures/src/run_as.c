/* Installed setuid root: shows how much room the spool has. It starts a helper by its bare name with the caller's PATH, so the
 * caller decides which program runs as root (CWE-426). SAFE: a fixed path and an environment of its own. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void)
{
    if (setgid(0) || setuid(0)) {
        fprintf(stderr, "run_as: must be installed setuid root\n");
        return 1;
    }
#ifdef SAFE
    char *env[] = {"PATH=/usr/bin:/bin", NULL};
    execle("/bin/df", "df", "/var", (char *)NULL, env);
#else
    execlp("df", "df", "/var", (char *)NULL);
#endif
    perror("df");
    return 1;
}
