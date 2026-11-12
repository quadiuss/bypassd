"""Pinned-key client: learn the server's SPKI pin, or check a request against a pin.

  pinned_get.py learn HOST          -> prints the SPKI sha256 pin of the presented leaf
  pinned_get.py check HOST PIN      -> GET / only if the leaf's SPKI matches PIN
Exit codes: 0 ok, 2 pin mismatch, 3 TLS/network failure.
"""
import base64
import hashlib
import socket
import ssl
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization


def leaf_spki(host, send_request=False):
    ctx = ssl.create_default_context()
    raw = socket.create_connection((host, 443), timeout=30)
    s = ctx.wrap_socket(raw, server_hostname=host)
    der = s.getpeercert(binary_form=True)
    if send_request:  # a normal client makes its request after the handshake
        s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        s.recv(64)
    s.close()
    cert = x509.load_der_x509_certificate(der)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    return "sha256/" + base64.b64encode(hashlib.sha256(spki).digest()).decode()


def main():
    mode, host = sys.argv[1], sys.argv[2]
    try:
        pin = leaf_spki(host, send_request=(mode == "learn"))
    except (OSError, ssl.SSLError) as e:
        print("TLS/network failure:", type(e).__name__, str(e)[:80])
        sys.exit(3)
    if mode == "learn":
        print(pin)
        return
    if pin != sys.argv[3]:
        print("PIN MISMATCH: presented", pin)
        sys.exit(2)
    ctx = ssl.create_default_context()
    s = ctx.wrap_socket(socket.create_connection((host, 443), timeout=30), server_hostname=host)
    s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    print("pinned GET", s.recv(64).split(b"\r\n")[0].decode())


if __name__ == "__main__":
    main()
