"""IPv4/IPv6 + TCP packets: parse, rewrite addresses and ports, fix checksums.

Pure Python and OS-independent, so it is tested on Linux. Used by Windows packet capture
(WinDivert hands over whole IP packets); no capture feature uses it yet (0.6 Phase 4a).
"""
import socket
import struct
from dataclasses import dataclass

TCP = 6
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


@dataclass
class Packet:
    version: int
    src: str
    dst: str
    proto: int
    ip_len: int            # length of the IP header (IPv6: the fixed 40 bytes)
    sport: int = 0
    dport: int = 0
    flags: int = 0
    tcp_len: int = 0       # length of the TCP header
    payload: bytes = b""


def checksum(data):
    """The Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def parse(buf):
    """A Packet, or None for anything that is not a complete IPv4/IPv6 TCP packet."""
    buf = bytes(buf)
    if len(buf) < 20:
        return None
    ver = buf[0] >> 4
    if ver == 4:
        ihl = (buf[0] & 0x0F) * 4
        total = struct.unpack_from("!H", buf, 2)[0]
        if ihl < 20 or len(buf) < total or total < ihl:
            return None
        frag = struct.unpack_from("!H", buf, 6)[0]
        p = Packet(4, socket.inet_ntoa(buf[12:16]), socket.inet_ntoa(buf[16:20]), buf[9], ihl)
        end = total
        if frag & 0x1FFF or frag & 0x2000:       # a fragment: ports may not be there
            return p if p.proto != TCP else None
    elif ver == 6:
        if len(buf) < 40:
            return None
        plen = struct.unpack_from("!H", buf, 4)[0]
        p = Packet(6, socket.inet_ntop(socket.AF_INET6, buf[8:24]),
                   socket.inet_ntop(socket.AF_INET6, buf[24:40]), buf[6], 40)
        end = 40 + plen
        if len(buf) < end:
            return None
    else:
        return None
    if p.proto != TCP:
        return p
    t = p.ip_len
    if end - t < 20:
        return None
    p.sport, p.dport = struct.unpack_from("!HH", buf, t)
    p.tcp_len = (buf[t + 12] >> 4) * 4
    p.flags = buf[t + 13]
    if p.tcp_len < 20 or t + p.tcp_len > end:
        return None
    p.payload = buf[t + p.tcp_len:end]
    return p


def _pseudo(buf, p, seg_len):
    if p.version == 4:
        return buf[12:20] + struct.pack("!BBH", 0, TCP, seg_len)
    return buf[8:40] + struct.pack("!IxxxB", seg_len, TCP)


def fix_checksums(buf):
    """Recompute the IPv4 header and TCP checksums in place (bytearray)."""
    p = parse(buf)
    if p is None:
        raise ValueError("not a TCP packet")
    if p.version == 4:
        buf[10:12] = b"\0\0"
        buf[10:12] = struct.pack("!H", checksum(bytes(buf[:p.ip_len])))
        end = struct.unpack_from("!H", buf, 2)[0]
    else:
        end = 40 + struct.unpack_from("!H", buf, 4)[0]
    t = p.ip_len
    buf[t + 16:t + 18] = b"\0\0"
    seg = bytes(buf[t:end])
    buf[t + 16:t + 18] = struct.pack("!H", checksum(_pseudo(bytes(buf), p, len(seg)) + seg))
    return buf


def rewrite(buf, src=None, dst=None, sport=None, dport=None):
    """A copy of the packet with new addresses/ports and correct checksums."""
    out = bytearray(buf)
    p = parse(out)
    if p is None or p.proto != TCP:
        raise ValueError("not a TCP packet")
    if p.version == 4:
        if src:
            out[12:16] = socket.inet_aton(src)
        if dst:
            out[16:20] = socket.inet_aton(dst)
    else:
        if src:
            out[8:24] = socket.inet_pton(socket.AF_INET6, src)
        if dst:
            out[24:40] = socket.inet_pton(socket.AF_INET6, dst)
    t = p.ip_len
    if sport is not None:
        out[t:t + 2] = struct.pack("!H", sport)
    if dport is not None:
        out[t + 2:t + 4] = struct.pack("!H", dport)
    return bytes(fix_checksums(out))


def valid(buf):
    """True if the IPv4 header checksum (v4) and the TCP checksum are correct."""
    p = parse(buf)
    if p is None or p.proto != TCP:
        return False
    b = bytes(buf)
    if p.version == 4:
        if checksum(b[:p.ip_len]) != 0:
            return False
        end = struct.unpack_from("!H", b, 2)[0]
    else:
        end = 40 + struct.unpack_from("!H", b, 4)[0]
    seg = b[p.ip_len:end]
    return checksum(_pseudo(b, p, len(seg)) + seg) == 0


def build_tcp(src, dst, sport, dport, flags=SYN, seq=1, ack=0, payload=b"", window=64240):
    """A minimal IPv4/IPv6 TCP packet (tests and self-tests)."""
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, window, 0, 0) + payload
    if ":" in dst:
        ip = struct.pack("!IHBB", 6 << 28, len(tcp), TCP, 64) + \
            socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
    else:
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, TCP, 0) + \
            socket.inet_aton(src) + socket.inet_aton(dst)
    return bytes(fix_checksums(bytearray(ip + tcp)))
