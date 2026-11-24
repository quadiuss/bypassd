"""Certificates without the `openssl` command: RSA keys and X.509 v3 in pure Python.

The Windows bundle ships only Python's standard library, which can use certificates but not
make them. This module makes the two kinds bypass needs:

  - a CA (basicConstraints CA, pathlen 0) limited by X.509 nameConstraints to the relay's
    domains, so its key cannot vouch for any other site (Windows and OpenSSL enforce this);
  - leaf certificates for one host (SAN, serverAuth), signed by that CA.

RSA-2048, SHA-256, PKCS#1 v1.5 signatures. Keys are written as PKCS#1 PEM
("RSA PRIVATE KEY"), which Python's ssl module loads. Checked against OpenSSL in the tests.
"""
import base64
import datetime
import hashlib
import os
import secrets

# ---------------------------------------------------------------- RSA

_SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]


def _probable_prime(n, rounds=40):
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits):
    while True:
        c = secrets.randbits(bits) | (3 << (bits - 2)) | 1      # top two bits set: n has 2*bits bits
        if _probable_prime(c):
            return c


def rsa_key(bits=2048, e=65537):
    """(n, e, d, p, q) of a new RSA key."""
    while True:
        p, q = _prime(bits // 2), _prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        try:
            d = pow(e, -1, phi)
        except ValueError:
            continue
        return p * q, e, d, p, q


# ---------------------------------------------------------------- DER

def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def seq(*items):
    return tlv(0x30, b"".join(items))


def set_(*items):
    return tlv(0x31, b"".join(items))


def integer(v):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=False)
    if b[0] & 0x80:
        b = b"\0" + b
    while len(b) > 1 and b[0] == 0 and not b[1] & 0x80:
        b = b[1:]
    return tlv(0x02, b)


def oid(dotted):
    parts = [int(x) for x in dotted.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, out)


def utf8(s):
    return tlv(0x0C, s.encode())


def bitstring(b):
    return tlv(0x03, b"\0" + b)


def named_bits(b):
    """A BIT STRING of named bits (key usage): DER drops trailing zero bits and counts them."""
    b = b.rstrip(b"\0") or b"\0"
    last = b[-1]
    unused = (last & -last).bit_length() - 1 if last else 0
    return tlv(0x03, bytes([unused]) + b)


def octets(b):
    return tlv(0x04, b)


def boolean(v):
    return tlv(0x01, b"\xff" if v else b"\0")


def ctx(n, body, constructed=True):
    return tlv((0xA0 if constructed else 0x80) | n, body)


def _time(dt):
    if dt.year < 2050:
        return tlv(0x17, dt.strftime("%y%m%d%H%M%SZ").encode())
    return tlv(0x18, dt.strftime("%Y%m%d%H%M%SZ").encode())


SHA256_RSA = seq(oid("1.2.840.113549.1.1.11"), b"\x05\x00")
RSA_ENC = seq(oid("1.2.840.113549.1.1.1"), b"\x05\x00")


def name(cn, org="bypassd"):
    return seq(set_(seq(oid("2.5.4.3"), utf8(cn))), set_(seq(oid("2.5.4.10"), utf8(org))))


def spki(n, e):
    return seq(RSA_ENC, bitstring(seq(integer(n), integer(e))))


def _key_id(n, e):
    return hashlib.sha1(seq(integer(n), integer(e))).digest()


def ext(dotted, critical, value):
    return seq(oid(dotted), *([boolean(True)] if critical else []), octets(value))


def _sign(tbs, n, d):
    digest = hashlib.sha256(tbs).digest()
    info = seq(seq(oid("2.16.840.1.101.3.4.2.1"), b"\x05\x00"), octets(digest))
    k = (n.bit_length() + 7) // 8
    em = b"\x00\x01" + b"\xff" * (k - len(info) - 3) + b"\x00" + info
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")


def certificate(subject, issuer, subject_key, issuer_key, extensions, days, serial=None):
    """DER of an X.509 v3 certificate. Keys are (n, e, d, p, q) tuples."""
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    tbs = seq(ctx(0, integer(2)),
              integer(serial or secrets.randbits(63) | 1),
              SHA256_RSA,
              issuer,
              seq(_time(now - datetime.timedelta(hours=1)), _time(now + datetime.timedelta(days=days))),
              subject,
              spki(subject_key[0], subject_key[1]),
              ctx(3, seq(*extensions)))
    return seq(tbs, SHA256_RSA, bitstring(_sign(tbs, issuer_key[0], issuer_key[2])))


def pem(der, label="CERTIFICATE"):
    b = base64.b64encode(der).decode()
    return f"-----BEGIN {label}-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) \
        + f"\n-----END {label}-----\n"


def key_pem(key):
    n, e, d, p, q = key
    der = seq(integer(0), integer(n), integer(e), integer(d), integer(p), integer(q),
              integer(d % (p - 1)), integer(d % (q - 1)), integer(pow(q, -1, p)))
    return pem(der, "RSA PRIVATE KEY")


def _pem_body(text):
    lines = [ln for ln in text.strip().splitlines() if not ln.startswith("-----")]
    return base64.b64decode("".join(lines))


# ---------------------------------------------------------------- DER reading (our own files)

def _read(buf, i):
    tag = buf[i]
    ln = buf[i + 1]
    i += 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(buf[i:i + k], "big")
        i += k
    return tag, buf[i:i + ln], i + ln


def _children(body):
    out, i = [], 0
    while i < len(body):
        tag, val, i = _read(body, i)
        out.append((tag, val))
    return out


def load_key(text):
    """(n, e, d, p, q) from a PKCS#1 PEM written by key_pem."""
    items = _children(_read(_pem_body(text), 0)[1])
    if len(items) == 3 and items[1][0] == 0x30:      # PKCS#8 ("PRIVATE KEY", OpenSSL 3): unwrap
        items = _children(_read(items[2][1], 0)[1])
    n, e, d, p, q = (int.from_bytes(v, "big") for _, v in items[1:6])
    return n, e, d, p, q


def cert_subject_der(text):
    """The subject Name (DER) of a PEM certificate, to name it as the issuer of its leaves."""
    cert = _children(_read(_pem_body(text), 0)[1])
    tbs = _children(cert[0][1])
    fields = tbs[1:] if tbs[0][0] == 0xA0 else tbs   # skip the [0] version
    subj_tag, subj = fields[4]
    return tlv(subj_tag, subj)


def thumbprint(text):
    """SHA-1 of the certificate's DER: how Windows names a certificate in a store."""
    return hashlib.sha1(_pem_body(text)).hexdigest().upper()


# ---------------------------------------------------------------- what bypass needs

def make_ca(cn, permitted_domains, days=3650, bits=2048):
    """(cert PEM, key PEM) of a CA that may only vouch for `permitted_domains`."""
    key = rsa_key(bits)
    subj = name(cn)
    kid = _key_id(key[0], key[1])
    # permittedSubtrees [0] IMPLICIT: the tag replaces the SEQUENCE OF GeneralSubtree
    subtrees = b"".join(seq(ctx(2, d.encode(), constructed=False)) for d in permitted_domains)
    exts = [ext("2.5.29.19", True, seq(boolean(True), integer(0))),                # CA, pathlen 0
            ext("2.5.29.15", True, named_bits(b"\x06")),                             # keyCertSign, cRLSign
            ext("2.5.29.14", False, octets(kid)),
            ext("2.5.29.30", True, seq(ctx(0, subtrees)))]                          # nameConstraints
    der = certificate(subj, subj, key, key, exts, days)
    return pem(der), key_pem(key)


def make_leaf(host, ca_cert_pem, ca_key_pem, days=30, key=None, bits=2048, crl_url=None):
    """(cert PEM, key PEM) for `host`, signed by the CA. `crl_url`: where the CA's revocation
    list is (Windows apps that check revocation refuse a certificate without one)."""
    ca_key = load_key(ca_key_pem)
    key = key or rsa_key(bits)
    exts = []
    if crl_url:
        # CRLDistributionPoints: DistributionPoint { [0] { fullName [0] { URI [6] } } }
        exts.append(ext("2.5.29.31", False, seq(seq(ctx(0, ctx(0, tlv(0x86, crl_url.encode())))))))
    exts += [ext("2.5.29.17", False, seq(ctx(2, host.encode(), constructed=False))),  # SAN dNSName
            ext("2.5.29.19", True, seq()),                                           # not a CA
            ext("2.5.29.15", True, named_bits(b"\xa0")),                              # digitalSignature, keyEncipherment
            ext("2.5.29.37", False, seq(oid("1.3.6.1.5.5.7.3.1"))),                  # serverAuth
            ext("2.5.29.14", False, octets(_key_id(key[0], key[1]))),
            ext("2.5.29.35", False, seq(ctx(0, _key_id(ca_key[0], ca_key[1]), constructed=False)))]
    der = certificate(name(host), cert_subject_der(ca_cert_pem), key, ca_key, exts, days)
    return pem(der), key_pem(key)


def make_crl(ca_cert_pem, ca_key_pem, days=30, number=None):
    """DER of an empty revocation list signed by the CA (nothing this CA issued is revoked)."""
    ca_key = load_key(ca_key_pem)
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    exts = [ext("2.5.29.35", False, seq(ctx(0, _key_id(ca_key[0], ca_key[1]), constructed=False))),
            ext("2.5.29.20", False, integer(number or int(now.timestamp())))]          # cRLNumber
    tbs = seq(integer(1), SHA256_RSA, cert_subject_der(ca_cert_pem),
              _time(now - datetime.timedelta(hours=1)), _time(now + datetime.timedelta(days=days)),
              ctx(0, seq(*exts)))
    return seq(tbs, SHA256_RSA, bitstring(_sign(tbs, ca_key[0], ca_key[2])))


def write_private(path, text):
    """Write a key file readable only by this user (0600 on POSIX; on Windows the per-user
    %LOCALAPPDATA% folder is already private)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
