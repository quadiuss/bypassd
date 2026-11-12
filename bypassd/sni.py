"""TLS ClientHello reading and SNI extraction. Protocol-only, no app knowledge."""
import struct

MAX_HELLO = 65536


def read_client_hello(sock, limit=MAX_HELLO):
    """Read the first TLS record (or whatever non-TLS bytes arrive first).

    Returns the raw bytes consumed so they can be replayed upstream verbatim.
    """
    buf = b""
    while len(buf) < 5:
        d = sock.recv(5 - len(buf))
        if not d:
            return buf
        buf += d
        if buf[0] != 0x16:  # not TLS: decide now, never wait for more bytes
            return buf
    ln = struct.unpack("!H", buf[3:5])[0]
    if ln > limit:
        return buf
    while len(buf) < 5 + ln:
        d = sock.recv(5 + ln - len(buf))
        if not d:
            break
        buf += d
    return buf


def parse_sni(rec):
    """Return the server_name from a TLS ClientHello record, or None."""
    try:
        if len(rec) < 6 or rec[0] != 0x16 or rec[5] != 0x01:
            return None
        p = 5 + 4 + 2 + 32          # record hdr, handshake hdr, version, random
        p += 1 + rec[p]              # session id
        p += 2 + struct.unpack("!H", rec[p:p + 2])[0]   # cipher suites
        p += 1 + rec[p]              # compression methods
        ext_len = struct.unpack("!H", rec[p:p + 2])[0]
        p += 2
        end = p + ext_len
        while p + 4 <= end:
            ext_type, ext_size = struct.unpack("!HH", rec[p:p + 4])
            p += 4
            if ext_type == 0:  # server_name
                list_end = p + 2 + struct.unpack("!H", rec[p:p + 2])[0]
                q = p + 2
                while q + 3 <= list_end:
                    name_type = rec[q]
                    name_len = struct.unpack("!H", rec[q + 1:q + 3])[0]
                    if name_type == 0:
                        return rec[q + 3:q + 3 + name_len].decode("ascii")
                    q += 3 + name_len
            p += ext_size
    except (IndexError, struct.error, UnicodeDecodeError):
        return None
    return None
