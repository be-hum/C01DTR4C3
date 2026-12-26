# The binaries in bin/ are committed: eval cases and tests name addresses in them. Rebuilding with another compiler moves
# the addresses, so update eval/cases/*/case.json afterwards (`pytest -m ghidra` says which ones no longer fit).
CFLAGS = -O0 -g0 -no-pie -fno-stack-protector -fcf-protection=none -U_FORTIFY_SOURCE -Wall
PAIRS = stack_copy heap_copy cmd_env
ALL = $(PAIRS) $(PAIRS:%=%_safe) upload null_read copies

all: $(ALL:%=bin/%) bin/switch_table bin/loop_writes
bin/%_safe: src/%.c src/net.h
	$(CC) $(CFLAGS) -DSAFE -o $@ $<
bin/switch_table: src/switch_table.c  # optimized for a jump table, stripped so that Ghidra finds the handler late
	$(CC) $(CFLAGS) -O2 -fno-inline -s -o $@ $<
bin/loop_writes: src/loop_writes.c  # optimized a little: pointers that move stay pointers, and no loop becomes a memcpy
	$(CC) $(CFLAGS) -O1 -fno-inline -o $@ $<
bin/%: src/%.c src/net.h
	$(CC) $(CFLAGS) -o $@ $<
.PHONY: all
