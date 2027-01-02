# The binaries in bin/ are committed: eval cases and tests name addresses in them. Rebuilding with another compiler moves
# the addresses, so update eval/cases/*/case.json afterwards (`pytest -m ghidra` says which ones no longer fit).
CFLAGS = -O0 -g0 -no-pie -fno-stack-protector -fcf-protection=none -U_FORTIFY_SOURCE -Wall
PAIRS = stack_copy heap_copy cmd_env
SCENES = leak_read file_get root_get open_store run_as tidy
ALL = $(PAIRS) $(PAIRS:%=%_safe) $(SCENES) $(SCENES:%=%_fixed) upload null_read copies

all: $(ALL:%=bin/%) bin/switch_table bin/loop_writes
bin/%_safe: src/%.c src/net.h
	$(CC) $(CFLAGS) -DSAFE -o $@ $<
bin/%_fixed: src/%.c src/net.h  # like _safe, for programs only the PoC stage is tested on (no eval case)
	$(CC) $(CFLAGS) -DSAFE -o $@ $<
bin/root_get: src/file_get.c src/net.h
	$(CC) $(CFLAGS) -DROOT -o $@ $<
bin/root_get_fixed: src/file_get.c src/net.h
	$(CC) $(CFLAGS) -DROOT -DSAFE -o $@ $<
bin/open_store bin/open_store_fixed: CFLAGS += -fPIE -pie  # its heap moves far, as in a program built today
bin/switch_table: src/switch_table.c  # optimized for a jump table, stripped so that Ghidra finds the handler late
	$(CC) $(CFLAGS) -O2 -fno-inline -s -o $@ $<
bin/loop_writes: src/loop_writes.c  # optimized a little: pointers that move stay pointers, and no loop becomes a memcpy
	$(CC) $(CFLAGS) -O1 -fno-inline -o $@ $<
bin/%: src/%.c src/net.h
	$(CC) $(CFLAGS) -o $@ $<
.PHONY: all
all: bin/fields bin/shapes
bin/shapes: CFLAGS += -O1 -fno-inline
