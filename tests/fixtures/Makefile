# The binaries in bin/ are committed: eval cases and tests name addresses in them. Rebuilding with another compiler moves
# the addresses, so update eval/cases/*/case.json afterwards (`pytest -m ghidra` says which ones no longer fit).
CFLAGS = -O0 -g0 -no-pie -fno-stack-protector -fcf-protection=none -U_FORTIFY_SOURCE -Wall
PAIRS = stack_copy heap_copy cmd_env
ALL = $(PAIRS) $(PAIRS:%=%_safe) upload null_read

all: $(ALL:%=bin/%)
bin/%_safe: src/%.c src/net.h
	$(CC) $(CFLAGS) -DSAFE -o $@ $<
bin/%: src/%.c src/net.h
	$(CC) $(CFLAGS) -o $@ $<
.PHONY: all
