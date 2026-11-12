"""Test helper: IPv6 echo origin (server) and client, for the local-IPv6 proxy test.

server: python3 ipv6_echo.py server ADDR PORT   (answers each connection with 'ECHO:'+data)
client: python3 ipv6_echo.py client ADDR PORT   (sends PING, prints the reply)
"""
import socket
import sys


def server(addr, port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(8)
    while True:
        c, _ = s.accept()
        d = c.recv(100)
        c.sendall(b"ECHO:" + d)
        c.close()


def client(addr, port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect((addr, port))
    s.sendall(b"PING")
    print(s.recv(100).decode())


if __name__ == "__main__":
    mode, addr, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    server(addr, port) if mode == "server" else client(addr, port)
