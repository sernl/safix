"""Loopback issuer for the SSH rotation check. Never log request bodies."""

import http.server
import pathlib
import sys


class Issuer(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        old, new = self.rfile.read(int(self.headers["content-length"])).split(b"\n")
        if self.path == "/change" and active == {old}:
            active.add(new)
            events.write("change\n")
        if self.path == "/retire" and active == {old, new}:
            if pathlib.Path("block-retirement").exists():
                self.send_error(503)
                return
            active.remove(old)
            events.write("retire\n")
        states = {(True, True): b"both", (True, False): b"old", (False, True): b"new"}
        self.send_response(200)
        self.end_headers()
        self.wfile.write(states.get((old in active, new in active), b"unknown"))


active = {sys.stdin.buffer.read()}
with open("events", "w", buffering=1) as events:
    with http.server.HTTPServer(("127.0.0.1", 0), Issuer) as service:
        pathlib.Path("port").write_text(str(service.server_port))
        service.serve_forever()
