#!/usr/bin/env python3
"""Fake FTP (:21) and Telnet (:23) listeners.

They only emit a banner and then close/discard input. They exist so the recon
scanner and the Suricata Telnet rules have something to fire on. Lab use only.
"""
import socket
import threading

FTP_BANNER = b"220 (vsFTPd 2.3.4)\r\n"
TELNET_BANNER = b"\r\nMetasploitable telnetd\r\nlogin: "


def serve(port: int, banner: bytes) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        try:
            conn.sendall(banner)
        except OSError:
            pass
        finally:
            conn.close()


if __name__ == "__main__":
    for p, b in ((21, FTP_BANNER), (23, TELNET_BANNER)):
        threading.Thread(target=serve, args=(p, b), daemon=True).start()
    threading.Event().wait()
