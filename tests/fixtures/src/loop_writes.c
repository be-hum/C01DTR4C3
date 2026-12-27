/* Writes that no call names (vh/ghidra/loop_writes.py). Each function shows one shape. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct item { struct item *next; int seen; };
static char table[64];

/* ends when the text does */
void until_nul(char *to, const char *from) { while (*from) { if (*from == '\\') from++; *to++ = *from++; } *to = 0; }

/* jumps by lengths found in the data */
void by_length(char *to, const unsigned char *from) {
    unsigned n = *from++;
    while (n) { to[0] = '.'; to += n; from += n; n = *from; }
}

/* compared with a length that somebody computed */
void counted(char *to, const char *from, int n) { for (int i = 0; i < n; i++) to[i] = from[i] ^ 0x20; }

/* counts down to zero: the constant is no limit, the start is */
void count_down(char *to, const char *from, unsigned n) { while (n--) *to++ = *from++ ^ 0x20; }

/* constants only */
void whole_table(int key) { for (int i = 0; i < 64; i++) table[i] = (char)(i * key); }

/* a list: each address is loaded, none is a position in a buffer */
void mark_seen(struct item *p) { for (; p; p = p->next) p->seen = 1; }

/* a read into the heap whose length the input gives */
char *body(int fd, int len) { char *b = malloc(4096); if (b && read(fd, b, len - 1) > 0) return b; return 0; }

int main(void) {
    char in[256], *out = malloc(64);
    int len = 0;
    struct item it = {0, 0};
    if (!out || read(0, in, sizeof in - 1) <= 0 || read(0, &len, sizeof len) <= 0) return 1;
    until_nul(out, in); by_length(out, (unsigned char *)in); counted(out, in, len); count_down(out, in, len);
    whole_table(in[0]); mark_seen(&it);
    char *b = body(0, len);
    printf("%s %d %d %p\n", out, table[3], it.seen, (void *)b);
    return 0;
}
