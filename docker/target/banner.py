#!/usr/bin/env python3
"""Tiny HTTP banner service on :80 so `nmap -sV` has something to fingerprint.

Intentionally leaks a fake passwd file at / and exposes no real function.
Lab use only.
"""
import http.server
import socketserver

BODY = (b"root:x:0:0:root:/root:/bin/bash\n"
        b"msfadmin:x:1000:1000:msfadmin,,,:/home/msfadmin:/bin/bash\n")


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Server", "metasploitable-lab/2.0")
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *args):  # silence the default logging
        pass


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    with ReusableTCPServer(("0.0.0.0", 80), Handler) as httpd:
        httpd.serve_forever()
