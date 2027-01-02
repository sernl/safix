"""Exercise service hooks against alternating PostgreSQL logins on the disposable runner."""

import http.server
import pathlib
import sys
import time

import psycopg2
from psycopg2 import sql
from psycopg2.extensions import encrypt_password


def set_login(role, password):
    verifier = None
    if password is not None:
        verifier = encrypt_password(password.decode(), role, admin, "scram-sha-256")
    with admin.cursor() as cursor:
        cursor.execute(sql.SQL("ALTER ROLE {} PASSWORD %s").format(sql.Identifier(role)), (verifier,))


def login(password):
    for role in ("blue", "green"):
        try:
            connection = psycopg2.connect(host="127.0.0.1", port=port, user=role,
                                          password=password.decode(), dbname="postgres",
                                          connect_timeout=3, sslmode="disable")
        except psycopg2.OperationalError as error:
            if "password authentication failed" not in str(error):
                raise
        else:
            connection.close()
            return role
    return None


def checkpoint(step):
    marker = pathlib.Path("stop-" + step)
    if marker.exists():
        pathlib.Path("hit-" + step).touch()
        deadline = time.monotonic() + 10
        while marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)


class Issuer(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == "/retire":
            pathlib.Path("retire-called").touch()
        body = self.rfile.read(int(self.headers["content-length"]))
        if self.path == "/login":
            result = b"yes" if login(body) else b"no"
        elif self.path == "/compare":
            result = state(initial, body)
        else:
            old, new = body.split(b"\n")
            accepted = state(old, new)
            if self.path == "/change" and accepted == b"old":
                set_login("green" if login(old) == "blue" else "blue", new)
                events.write("change\n")
                checkpoint("changed")
            if self.path == "/retire" and accepted == b"both":
                if pathlib.Path("block-retirement").exists():
                    self.send_error(503)
                    return
                set_login(login(old), None)
                events.write("retire\n")
                checkpoint("retired")
            if self.path == "/verify":
                checkpoint("verify")
            result = state(old, new)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(result)


def state(old, new):
    states = {(True, True): b"both", (True, False): b"old", (False, True): b"new"}
    return states.get((bool(login(old)), bool(login(new))), b"unknown")


initial = sys.stdin.buffer.read()
port = int(sys.argv[1])
admin = psycopg2.connect(host=str(pathlib.Path.cwd()), port=port, user="postgres", dbname="postgres")
admin.autocommit = True
with admin.cursor() as cursor:
    cursor.execute("CREATE ROLE blue LOGIN; CREATE ROLE green LOGIN")
set_login("blue", initial)
with open("events", "w", buffering=1) as events:
    with http.server.HTTPServer(("127.0.0.1", 0), Issuer) as service:
        pathlib.Path("port").write_text(str(service.server_port))
        service.serve_forever()
