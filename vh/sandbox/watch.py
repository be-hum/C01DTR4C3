"""Runs the victim of a scenario and writes down what it sends, for the human at gate 2 and for the normal-use client (SPEC 11.12).
Belongs to vh, runs in the victim's container, standard library only. One line per send in /sent/log: connection number, hex."""
import runpy
import socket

LIMIT = 1 << 20
_real, _log, _state = socket.socket, open("/sent/log", "a", buffering=1), {"bytes": 0, "connections": 0}


class Watched(_real):
    def _note(self, data):
        data = bytes(data)
        if _state["bytes"] < LIMIT and data:
            _state["bytes"] += len(data)
            if not hasattr(self, "_number"):
                _state["connections"] += 1
                self._number = _state["connections"]
            _log.write("%d %s\n" % (self._number, data.hex()))

    def send(self, data, *a):
        n = super().send(data, *a)
        self._note(memoryview(data).cast("B")[:n])
        return n

    def sendall(self, data, *a):
        self._note(data)
        return super().sendall(data, *a)

    def sendto(self, data, *a):
        self._note(data)
        return super().sendto(data, *a)

    def sendmsg(self, buffers, *a):
        buffers = [bytes(b) for b in buffers]
        n = super().sendmsg(buffers, *a)
        self._note(b"".join(buffers)[:n])
        return n


socket.socket = Watched
runpy.run_path("/victim.py", run_name="__main__")
