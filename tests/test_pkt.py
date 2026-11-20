"""Packet parsing and rewriting for Windows capture (0.6 Phase 4a). Pure Python, any OS."""
import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from bypassd import pkt  # noqa: E402


def test_ipv4_header_checksum_known_vector():
    # The textbook example: header with checksum field zeroed -> 0xB861.
    hdr = bytes.fromhex("450000730000400040110000c0a80001c0a800c7")
    assert pkt.checksum(hdr) == 0xB861
    assert pkt.checksum(hdr[:10] + b"\xb8\x61" + hdr[12:]) == 0


def _independent_tcp_sum(packet, v6):
    """A second, deliberately naive TCP checksum (one's complement of the 16-bit word sum)."""
    if v6:
        plen = struct.unpack("!H", packet[4:6])[0]
        seg = packet[40:40 + plen]
        pseudo = packet[8:40] + plen.to_bytes(4, "big") + b"\0\0\0\x06"
    else:
        ihl = (packet[0] & 15) * 4
        total = struct.unpack("!H", packet[2:4])[0]
        seg = packet[ihl:total]
        pseudo = packet[12:20] + b"\0\x06" + len(seg).to_bytes(2, "big")
    data = pseudo + seg + (b"\0" if len(seg) % 2 else b"")
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return total


@pytest.mark.parametrize("src,dst", [("10.0.0.5", "23.1.2.3"), ("2001:db8::5", "2606:4700::1")])
def test_build_parse_rewrite_round_trip(src, dst):
    v6 = ":" in dst
    syn = pkt.build_tcp(src, dst, 50000, 443, payload=b"\x16\x03\x01hello")  # odd length payload
    assert pkt.valid(syn)
    assert _independent_tcp_sum(syn, v6) == 0xFFFF
    p = pkt.parse(syn)
    assert (p.version, p.src, p.dst, p.sport, p.dport) == (6 if v6 else 4, src, dst, 50000, 443)
    assert p.flags == pkt.SYN and p.payload == b"\x16\x03\x01hello"

    new_dst = "::1" if v6 else "127.0.0.1"
    out = pkt.rewrite(syn, dst=new_dst, dport=6000)
    q = pkt.parse(out)
    assert (q.src, q.dst, q.sport, q.dport, q.payload) == (src, new_dst, 50000, 6000, p.payload)
    assert pkt.valid(out) and _independent_tcp_sum(out, v6) == 0xFFFF
    back = pkt.rewrite(out, dst=dst, dport=443)
    assert back == syn                                   # NAT there and back is exact

    broken = bytearray(out)
    broken[-1] ^= 0xFF
    assert not pkt.valid(bytes(broken))


def test_parse_rejects_junk_and_handles_fragments():
    assert pkt.parse(b"") is None
    assert pkt.parse(b"\x45" + bytes(10)) is None
    syn = bytearray(pkt.build_tcp("10.0.0.1", "10.0.0.2", 1, 2))
    syn[6:8] = struct.pack("!H", 0x2000)                 # "more fragments": ports not trusted
    assert pkt.parse(bytes(syn)) is None
    udp = bytearray(syn)
    udp[6:8] = b"\0\0"
    udp[9] = 17
    assert pkt.parse(bytes(udp)).proto == 17
    with pytest.raises(ValueError):
        pkt.rewrite(bytes(udp), dport=1)
