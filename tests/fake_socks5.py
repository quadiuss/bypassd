"""Test helper: a SOCKS5 server (no-auth, CONNECT) that dials targets directly.

It is NOT a bypass. It only exists to exercise bypassd's tunnel code path with a
real SOCKS5 wire protocol. Outgoing sockets carry SO_MARK 1 so the nft redirect
rule does not capture them.
"""
import socket
import sys
import threading

MARK = 1


def relay(a, b):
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
    try:
        c.recv(3)
        c.sendall(b"\x05\x00")
        hdr = c.recv(4)
        if hdr[1] != 1:
            c.sendall(b"\x05\x07\x00\x01" + b"\x00" * 6)
            return
        if hdr[3] == 3:
            n = c.recv(1)[0]
            host = c.recv(n).decode("idna") if n else ""
        elif hdr[3] == 1:
            host = socket.inet_ntoa(c.recv(4))
        else:
            c.sendall(b"\x05\x08\x00\x01" + b"\x00" * 6)
            return
        port = int.from_bytes(c.recv(2), "big")
        up = socket.socket()
        up.setsockopt(socket.SOL_SOCKET, 36, MARK)  # SO_MARK
        up.connect((host, port))
        c.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
        t = threading.Thread(target=relay, args=(up, c), daemon=True)
        t.start()
        relay(c, up)
        t.join()
    except OSError:
        pass
    finally:
        c.close()


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 1081
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
