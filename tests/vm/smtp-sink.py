#!/usr/bin/python3
"""Nur Test: SMTP-Empfänger für Authelia (wie mailpit, ohne Image).

Nimmt jede Mail an (ohne TLS und Anmeldung, AUTH PLAIN/LOGIN wird
akzeptiert) und legt sie als <n>.eml in <verzeichnis> ab.

Aufruf: smtp-sink.py <adresse> <port> <verzeichnis>
"""
import socketserver
import sys
from pathlib import Path

address, port, directory = sys.argv[1], int(sys.argv[2]), Path(sys.argv[3])
directory.mkdir(parents=True, exist_ok=True)


class Handler(socketserver.StreamRequestHandler):
    def send(self, line):
        self.wfile.write((line + "\r\n").encode())

    def handle(self):
        self.send("220 havora-e2e-sink ESMTP")
        while True:
            line = self.rfile.readline()
            if not line:
                return
            command = line.decode(errors="replace").strip()
            verb = command.split(" ", 1)[0].upper()
            if verb in ("EHLO", "HELO"):
                self.send("250-havora-e2e-sink")
                self.send("250-AUTH PLAIN LOGIN")
                self.send("250 8BITMIME")
            elif verb == "AUTH":
                parts = command.split()
                if parts[1].upper() == "LOGIN":
                    prompts = ["334 UGFzc3dvcmQ6"] if len(parts) == 3 else ["334 VXNlcm5hbWU6", "334 UGFzc3dvcmQ6"]
                    for prompt in prompts:
                        self.send(prompt)
                        self.rfile.readline()
                elif len(parts) == 2:
                    self.send("334 ")
                    self.rfile.readline()
                self.send("235 2.7.0 ok")
            elif verb == "DATA":
                self.send("354 weiter")
                data = []
                while True:
                    chunk = self.rfile.readline()
                    if chunk in (b".\r\n", b".\n", b""):
                        break
                    data.append(chunk[1:] if chunk.startswith(b"..") else chunk)
                n = len(list(directory.glob("*.eml"))) + 1
                (directory / f"{n:04d}.eml").write_bytes(b"".join(data))
                self.send("250 2.0.0 angenommen")
            elif verb == "QUIT":
                self.send("221 tschüss")
                return
            else:
                self.send("250 ok")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


Server((address, port), Handler).serve_forever()
