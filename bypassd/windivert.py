"""Minimal ctypes binding for WinDivert 2.2 (Windows packet capture; needs admin rights).

0.6 Phase 4a only: this checks whether the WinDivert driver can load on a machine, and that
packets come through intact. No bypass feature uses it yet. WinDivert itself (WinDivert.dll and
WinDivert64.sys, LGPL-3.0, https://github.com/basil00/WinDivert) is not shipped with bypass.

    python -m bypassd.windivert selftest <folder with WinDivert.dll and WinDivert64.sys>

prints one JSON line: whether the driver opened, the Windows error if not, and whether a real
outgoing packet was seen and parsed.
"""
import ctypes
import json
import os
import socket
import sys
import threading
import time

LAYER_NETWORK = 0
FLAG_SNIFF, FLAG_DROP, FLAG_RECV_ONLY, FLAG_SEND_ONLY = 1, 2, 4, 8
SHUTDOWN_RECV, SHUTDOWN_BOTH = 1, 3
ADDRESS_SIZE = 80          # sizeof(WINDIVERT_ADDRESS) in 2.x
INVALID_HANDLE = ctypes.c_void_p(-1).value
MAX_PACKET = 0xFFFF

ERRORS = {
    2: "ERROR_FILE_NOT_FOUND: WinDivert64.sys is missing (antivirus may have removed it)",
    5: "ERROR_ACCESS_DENIED: needs administrator rights",
    87: "ERROR_INVALID_PARAMETER: bad filter or flags",
    193: "ERROR_BAD_EXE_FORMAT: wrong driver for this CPU (32-bit, or ARM64)",
    577: "ERROR_INVALID_IMAGE_HASH: Windows refused the driver signature "
         "(Memory Integrity, Secure Boot policy or a revoked certificate)",
    654: "ERROR_DRIVER_FAILED_PRIOR_UNLOAD: another WinDivert version is loaded; reboot",
    1060: "ERROR_SERVICE_DOES_NOT_EXIST: the driver service could not be created",
    1275: "ERROR_DRIVER_BLOCKED: Windows or security software blocked the driver",
    232: "ERROR_NO_DATA: the handle was shut down (no packet arrived)",
    1753: "EPT_S_NOT_REGISTERED: the Base Filtering Engine service is off",
}


class Address(ctypes.Structure):
    """WINDIVERT_ADDRESS, kept opaque except for the bits bypass reads."""
    _fields_ = [("raw", ctypes.c_uint8 * ADDRESS_SIZE)]

    @property
    def bits(self):
        return int.from_bytes(bytes(self.raw[8:12]), "little")

    @property
    def layer(self):
        return self.bits & 0xFF

    @property
    def outbound(self):
        return bool(self.bits >> 17 & 1)

    @property
    def loopback(self):
        return bool(self.bits >> 18 & 1)

    @property
    def ipv6(self):
        return bool(self.bits >> 20 & 1)

    @property
    def if_idx(self):
        return int.from_bytes(bytes(self.raw[16:20]), "little")


class WinDivert:
    def __init__(self, dll_dir):
        # Load the DLL from this folder only (and the driver next to it), never from PATH.
        path = os.path.join(dll_dir, "WinDivert.dll")
        self.dll = ctypes.WinDLL(path, use_last_error=True)
        d = self.dll
        d.WinDivertOpen.restype = ctypes.c_void_p
        d.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int16, ctypes.c_uint64]
        d.WinDivertRecv.restype = ctypes.c_bool
        d.WinDivertRecv.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint,
                                    ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(Address)]
        d.WinDivertSend.restype = ctypes.c_bool
        d.WinDivertSend.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint,
                                    ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(Address)]
        d.WinDivertShutdown.restype = ctypes.c_bool
        d.WinDivertShutdown.argtypes = [ctypes.c_void_p, ctypes.c_int]
        d.WinDivertClose.restype = ctypes.c_bool
        d.WinDivertClose.argtypes = [ctypes.c_void_p]

    def open(self, filt, layer=LAYER_NETWORK, priority=0, flags=0):
        h = self.dll.WinDivertOpen(filt.encode(), layer, priority, flags)
        if h is None or h == INVALID_HANDLE:
            err = ctypes.get_last_error()
            raise OSError(err, ERRORS.get(err, f"Windows error {err}"))
        return Handle(self.dll, h)


class Handle:
    def __init__(self, dll, h):
        self.dll, self.h = dll, h
        self.buf = ctypes.create_string_buffer(MAX_PACKET)

    def recv(self):
        addr = Address()
        n = ctypes.c_uint(0)
        if not self.dll.WinDivertRecv(self.h, self.buf, MAX_PACKET, ctypes.byref(n), ctypes.byref(addr)):
            err = ctypes.get_last_error()
            raise OSError(err, ERRORS.get(err, f"Windows error {err}"))
        return self.buf.raw[:n.value], addr

    def send(self, packet, addr):
        n = ctypes.c_uint(0)
        data = ctypes.create_string_buffer(bytes(packet), len(packet))
        if not self.dll.WinDivertSend(self.h, data, len(packet), ctypes.byref(n), ctypes.byref(addr)):
            err = ctypes.get_last_error()
            raise OSError(err, ERRORS.get(err, f"Windows error {err}"))
        return n.value

    def shutdown(self):
        self.dll.WinDivertShutdown(self.h, SHUTDOWN_BOTH)

    def close(self):
        if self.h is not None:
            self.dll.WinDivertClose(self.h)
            self.h = None


def selftest(dll_dir, host="example.com", timeout=10):
    """Open the driver with a filter that matches nothing, then sniff one real outgoing SYN."""
    from . import pkt
    out = {"dll_dir": dll_dir, "opened": False}
    try:
        wd = WinDivert(dll_dir)
    except OSError as e:
        out["error"] = f"cannot load WinDivert.dll: {e}"
        return out
    try:
        h = wd.open("false")
        h.close()
        out["opened"] = True
    except OSError as e:
        out["error_code"], out["error"] = e.errno, e.strerror
        return out
    # Sniff (copy, not divert): the connection itself is untouched.
    try:
        ip = socket.gethostbyname(host)
        h = wd.open(f"outbound and tcp.Syn and ip.DstAddr == {ip} and tcp.DstPort == 443",
                    flags=FLAG_SNIFF | FLAG_RECV_ONLY)
    except OSError as e:
        out["sniffed"] = {"error": f"{type(e).__name__}: {e}"}
        return out
    got = {}

    def reader():
        try:
            data, addr = h.recv()
            p = pkt.parse(data)
            # Outbound checksums are often left to the network card (offload), so a wrong
            # checksum here is normal; the address flags say whether WinDivert computed them.
            bits = addr.bits
            got.update(len=len(data), outbound=addr.outbound, parsed=bool(p),
                       dst=p and f"{p.dst}:{p.dport}", syn=bool(p and p.flags & pkt.SYN),
                       ip_checksum_valid_flag=bool(bits >> 21 & 1),
                       tcp_checksum_valid_flag=bool(bits >> 22 & 1),
                       checksums_ok_as_captured=pkt.valid(data))
        except OSError as e:
            got["error"] = str(e)

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    time.sleep(0.5)
    started = time.time()
    try:
        socket.create_connection((ip, 443), timeout=timeout).close()
    except OSError as e:
        got.setdefault("connect_error", str(e))
    t.join(timeout)
    h.shutdown()
    t.join(2)                       # let a recv cut short by the shutdown report itself
    h.close()
    if "len" not in got:
        got["error"] = f"no packet within {timeout}s"
    out["sniffed"] = got
    out["seconds"] = round(time.time() - started, 2)
    return out


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "selftest":
        res = selftest(sys.argv[2])
        print(json.dumps(res))
        sys.exit(0 if res.get("opened") else 1)
    sys.exit(__doc__)
