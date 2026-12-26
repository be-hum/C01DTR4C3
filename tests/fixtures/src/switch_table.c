/* A handler that is only called through a table and jumps through a jump table, in a stripped binary: Ghidra finds the
   function late and used to end it at the jump, so the copy in the last case was in no function. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static char seen[64];

static int handle(char *buf, long n) {
    char out[32];
    switch (buf[0]) {
    case 'a': return puts("alpha");
    case 'b': return puts("bravo") + (int)n;
    case 'c': return (int)strlen(buf) * 3;
    case 'd': seen[n & 63] = 1; return 7;
    case 'e': return printf("%ld\n", n);
    case 'f': strcpy(out, buf + 1); return puts(out);
    }
    return 0;
}

static int (*const table[])(char *, long) = { handle, handle };

int main(int argc, char **argv) {
    char buf[256];
    long n = read(0, buf, sizeof buf - 1);
    if (n < 1) return 1;
    buf[n] = 0;
    return table[argc & 1](buf, n);
}
