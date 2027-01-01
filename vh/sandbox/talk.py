"""Runs the normal-use client (/poc/client.py) and writes down how much it exchanged with the target, so that a script that tried
nothing is not taken for a comparison (SPEC 11.12). Belongs to vh, standard library only, x86_64 and aarch64 Linux.
The numbers are the kernel's own count for each connection to the target's port, so TLS and every way to read or write are included.
Result in /out/talk: a line per connection, `sent received`. For a client with an account on the target's system (SNITCH_TARGET is set, SPEC
11.13) there are also the words target, connect and file: it started the target, reached a socket, opened a file of the system."""
import atexit
import os
import runpy
import socket
import struct
import sys
import weakref

PORT = int(os.environ.get("SNITCH_PORT") or 0)
APART = bool(os.environ.get("SNITCH_APART"))  # it cannot connect; what counts is what those who came to it exchanged
_real, _open = socket.socket, weakref.WeakSet()


def _write(line):
    with open("/out/talk", "a") as f:
        f.write(line + "\n")


class Counted(_real):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        _open.add(self)

    def _count(self):
        """Once, as long as the connection still has its number."""
        if self.fileno() < 0 or getattr(self, "_counted", False):
            return
        try:
            info = self.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 136)
            port = getattr(self, "_port", None) or self.getpeername()[1]  # TLS takes over a socket that is connected already
            acked, received = struct.unpack_from("QQ", info, 120)
        except (OSError, struct.error, IndexError, TypeError):
            return  # not TCP, or never connected
        if port == PORT or APART:
            self._counted = True
            _write("%d %d" % (max(0, acked - 1), received))  # the kernel counts the opening of the connection as one

    def connect(self, address):
        self._port = address[1] if isinstance(address, tuple) else None
        return super().connect(address)

    def connect_ex(self, address):
        self._port = address[1] if isinstance(address, tuple) else None
        return super().connect_ex(address)

    def _real_close(self, *a):
        self._count()
        return super()._real_close(*a)

    def __del__(self):
        self._count()


@atexit.register
def _rest():
    for s in list(_open):
        s._count()


TARGET, _done = os.environ.get("SNITCH_TARGET"), set()
OWN = ("/tmp", "/out", "/poc", "/proc", "/sys", "/dev", "/usr", "/lib", "/bin", "/snitch")


def _watch(event, args):
    what = None
    if event in ("subprocess.Popen", "os.exec", "os.posix_spawn", "os.system") and TARGET.rsplit("/", 1)[1] in repr(args[:2]):
        what = "target"
    elif event == "socket.connect" and "snitch_door" not in repr(args[1]):
        what = "connect"
    elif event == "open" and isinstance(args[0], (str, bytes)) and not os.path.abspath(os.fsdecode(args[0])).startswith(OWN):
        what = "file"
    if what and what not in _done:
        _done.add(what)
        _write(what)


if TARGET:
    sys.addaudithook(_watch)
socket.socket = Counted
runpy.run_path("/poc/client.py", run_name="__main__")
