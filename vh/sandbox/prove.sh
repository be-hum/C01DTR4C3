#!/bin/sh
# /snitch/prove <nonce>: connect to vh's door and say the nonce. vh asks the kernel which user is at the other end.
exec /snitch/tools/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 --library-path /snitch/tools/lib/x86_64-linux-gnu --argv0 /snitch/tools/bin/python3 /snitch/tools/bin/python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect("/snitch_door/door")
s.sendall(sys.argv[1].encode() + b"\n")
print(s.recv(100).decode(), end="")' "$1"
