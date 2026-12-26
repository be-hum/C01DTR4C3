/* CWE-78: text from QUERY_STRING becomes part of a shell command. -DSAFE lets only letters and digits through. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int lookup(const char *q) {
    char cmd[256];
#ifdef SAFE
    for (const char *c = q; *c; c++)
        if (!(*c >= 'a' && *c <= 'z') && !(*c >= '0' && *c <= '9'))
            return -1;
#endif
    snprintf(cmd, sizeof cmd, "echo %s", q);
    return system(cmd);
}

int main(void) {
    char *q = getenv("QUERY_STRING");
    if (q == NULL)
        return 1;
    return lookup(q) != 0;
}
