"""A short identity for "the network this machine is on", so verdicts learned on campus Wi-Fi
are not used at home and the other way round.

Built from the default gateway's address and the /16 of the local address used to reach
the internet. Works the same inside bypass's private network (pasta copies both from the host).
Recomputed at most once a minute.
"""
import ctypes
import hashlib
import socket
import struct
import sys
import time

_cache = {"t": 0.0, "id": "unknown"}


def _local_prefix():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("1.1.1.1", 53))          # no packet is sent for a UDP connect
            ip = s.getsockname()[0]
        finally:
            s.close()
        return ".".join(ip.split(".")[:2])
    except OSError:
        return "?"


def _gateway_windows():
    """Next hop towards the internet, from GetBestRoute (iphlpapi; no admin needed)."""
    try:
        row = (ctypes.c_ulong * 14)()            # MIB_IPFORWARDROW: 14 DWORDs, next hop is [3]
        dest = struct.unpack("<I", socket.inet_aton("1.1.1.1"))[0]
        if ctypes.windll.iphlpapi.GetBestRoute(dest, 0, ctypes.byref(row)) != 0:
            return ""
        hop = socket.inet_ntoa(struct.pack("<I", row[3]))
        return "" if hop == "0.0.0.0" else hop
    except (AttributeError, OSError):
        return ""


def _gateway():
    if sys.platform == "win32":
        return _gateway_windows()
    try:
        with open("/proc/net/route") as fh:
            for line in fh.readlines()[1:]:
                f = line.split()
                if len(f) > 2 and f[1] == "00000000":
                    g = int(f[2], 16)
                    return socket.inet_ntoa(g.to_bytes(4, "little"))
    except (OSError, ValueError):
        pass
    return ""


def current():
    now = time.monotonic()
    if now - _cache["t"] > 60:
        raw = f"{_gateway()}|{_local_prefix()}"
        _cache["id"] = hashlib.sha1(raw.encode()).hexdigest()[:8]
        _cache["t"] = now
    return _cache["id"]
