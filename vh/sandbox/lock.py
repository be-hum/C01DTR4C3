"""The door that SECRET opens in a scenario (SPEC 11.10). Belongs to vh, runs in a container of its own, standard library only.

It sends `<challenge>\n` and expects hex(HMAC-SHA256(SECRET, challenge)) + `\n`: the answer shows that the PoC can use the
secret, not only that some bytes of it went by. A right answer gets `<GOAL>\n`, any other one `denied\n`.
"""
import hashlib
import hmac
import os
import secrets
import socketserver

PORT = 47611


class Door(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        challenge = secrets.token_hex(16)
        self.wfile.write(challenge.encode() + b"\n")
        want = hmac.new(os.environ["SNITCH_SECRET"].encode(), challenge.encode(), hashlib.sha256).hexdigest()
        try:
            got = self.rfile.readline(200).strip().decode("ascii", "replace").lower()
        except OSError:
            return
        ok = hmac.compare_digest(got.encode(), want.encode())
        self.wfile.write((os.environ["SNITCH_GOAL"] if ok else "denied").encode() + b"\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("127.0.0.1", PORT), Door).serve_forever()
