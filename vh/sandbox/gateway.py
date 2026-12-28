"""The only way out while an environment image is built (SPEC 11.11): an HTTP proxy that reaches package archives of Linux
distributions and nothing else. Belongs to vh, runs in a container of its own, standard library only.

    python3 -I gateway.py '["archive.ubuntu.com", ...]'
"""
import http.client
import json
import select
import socket
import socketserver
import sys
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

PORT = 3128
HOSTS = set()


class Gate(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 120

    def refuse(self, host):
        self.close_connection = True
        self.send_error(403, "coldtrace: %s is not a package archive that may be used" % host)

    def do_CONNECT(self):
        host, _, port = self.path.rpartition(":")
        if host.lower() not in HOSTS or port != "443":
            return self.refuse(host)
        with socket.create_connection((host, 443), 30) as up:
            self.send_response_only(200, "ok")
            self.end_headers()
            self.close_connection = True
            ends = {self.connection: up, up: self.connection}
            while True:
                ready = select.select(list(ends), [], [], 120)[0]
                if not ready:
                    return None
                for s in ready:
                    data = s.recv(65536)
                    if not data:
                        return None
                    ends[s].sendall(data)

    def do_GET(self):
        u = urlsplit(self.path)
        host = (u.hostname or "").lower()
        if u.scheme != "http" or host not in HOSTS or u.port not in (None, 80) or u.query or u.username:
            return self.refuse(host or self.path[:80])
        up = http.client.HTTPConnection(host, 80, timeout=60)
        keep = ("range", "if-range", "if-modified-since", "accept", "user-agent", "cache-control")
        up.request(self.command, u.path, headers={"Host": host, **{k: v for k, v in self.headers.items() if k.lower() in keep}})
        r = up.getresponse()
        self.close_connection = True
        self.send_response_only(r.status, r.reason)
        for k, v in r.getheaders():
            if k.lower() not in ("connection", "transfer-encoding", "keep-alive"):
                self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        while self.command != "HEAD":
            data = r.read(65536)
            if not data:
                break
            self.wfile.write(data)
        return None

    do_HEAD = do_GET

    def log_message(self, *a):
        pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    HOSTS.update(json.loads(sys.argv[1]))
    Server(("0.0.0.0", PORT), Gate).serve_forever()
