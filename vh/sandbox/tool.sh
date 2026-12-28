#!/bin/sh
# gdb, python3, strace and so on inside an environment that has none: runs the program of the same name from vh's tools.
T=/snitch/tools
n=${0##*/}
set -- --library-path $T/lib/x86_64-linux-gnu --argv0 "$T/bin/$n" "$T/bin/$n" "$@"
[ "$n" = gdb ] && export PYTHONHOME=$T && shift 5 && set -- --library-path $T/lib/x86_64-linux-gnu --argv0 $T/bin/gdb $T/bin/gdb -data-directory $T/share/gdb "$@"
exec $T/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$@"
