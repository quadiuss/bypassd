"""A stand-in for an SNI-filtering network, for tests on machines whose network blocks nothing.

Listens on ADDR:443. A connection whose FIRST packet contains a blocked name is reset (as
IIScWLAN-style filters do); anything else is forwarded unchanged to the real server, so the
TLS session and certificate are the real ones. Point the site's name at ADDR (hosts file).

usage: python fake_dpi.py ADDR UPSTREAM_IP NAME [NAME...]
"""
import socket
import struct
import sys
import threading

addr, upstream, names = sys.argv[1], sys.argv[2], [n.encode() for n in sys.argv[3:]]


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(c):
    first = c.recv(65536)
    if any(n in first for n in names):
        print(f"fake-dpi: RESET (saw a blocked name in the first packet, {len(first)} bytes)", flush=True)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        c.close()
        return
    print(f"fake-dpi: pass (first packet {len(first)} bytes, no blocked name)", flush=True)
    up = socket.create_connection((upstream, 443), timeout=10)
    up.settimeout(None)
    up.sendall(first)
    threading.Thread(target=pipe, args=(up, c), daemon=True).start()
    pipe(c, up)


srv = socket.socket()
srv.bind((addr, 443))
srv.listen(64)
print(f"fake-dpi on {addr}:443 -> {upstream}, blocking {sys.argv[3:]}", flush=True)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
