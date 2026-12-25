"""Which programs connect to the internet around bypass (Windows).

During a run, the TCP connection table (GetExtendedTcpTable, the same data as `netstat -ano`) is
read every few seconds. Connections from other programs to remote port 443 or 80 that do not go
to this PC's own proxy are written to <run>/connections.txt. `bypass report` summarises them:
that list is what proxy mode cannot reach and packet capture would have to.

No admin rights needed. The table parsing is plain Python so it is tested on any OS.
"""
import ctypes
import os
import socket
import struct
import sys
import threading
import time

IS_WINDOWS = sys.platform == "win32"
AF_INET, AF_INET6 = 2, 23
TCP_TABLE_OWNER_PID_ALL = 5
STATES = {1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED",
          6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK",
          11: "TIME_WAIT", 12: "DELETE_TCB"}
WATCH_PORTS = (443, 80)
ROW4 = struct.Struct("<IIIIII")                 # state, laddr, lport, raddr, rport, pid
ROW6 = struct.Struct("<16sII16sIIII")           # laddr, lscope, lport, raddr, rscope, rport, state, pid


def _port(dw):
    return socket.ntohs(dw & 0xFFFF)


def parse_table(buf, family):
    """Rows of a TCP_TABLE_OWNER_PID_* buffer: (state, local, lport, remote, rport, pid)."""
    (n,) = struct.unpack_from("<I", buf, 0)
    out = []
    if family == AF_INET:
        for i in range(n):
            st, la, lp, ra, rp, pid = ROW4.unpack_from(buf, 4 + i * ROW4.size)
            out.append((st, socket.inet_ntoa(struct.pack("<I", la)), _port(lp),
                        socket.inet_ntoa(struct.pack("<I", ra)), _port(rp), pid))
    else:
        for i in range(n):
            la, _ls, lp, ra, _rs, rp, st, pid = ROW6.unpack_from(buf, 4 + i * ROW6.size)
            out.append((st, socket.inet_ntop(socket.AF_INET6, la), _port(lp),
                        socket.inet_ntop(socket.AF_INET6, ra), _port(rp), pid))
    return out


def _loopback(ip):
    return ip.startswith("127.") or ip in ("::1", "0.0.0.0", "::") or ip.startswith("::ffff:127.")


def direct_rows(rows, own_pid, also=()):
    """Outgoing connections to the web that do not go through bypass's local proxy.
    `also`: bypass's own helpers (tor.exe), which connect out on purpose."""
    skip = {0, 4, own_pid, *also}
    return [r for r in rows
            if r[5] not in skip and r[0] in (3, 5) and r[4] in WATCH_PORTS
            and not _loopback(r[3])]


def read_table(family):
    iphlpapi = ctypes.windll.iphlpapi
    size = ctypes.c_ulong(0)
    iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0)
    for _ in range(3):
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = ctypes.c_ulong(len(buf))
        rc = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, family,
                                          TCP_TABLE_OWNER_PID_ALL, 0)
        if rc == 0:
            return parse_table(buf.raw, family)
        if rc != 122:                   # ERROR_INSUFFICIENT_BUFFER: the table grew, try again
            break
    return []


def process_image(pid):
    """Full path of a process's program, or None. Not cached: Windows reuses process ids."""
    try:
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x1000, False, pid)        # PROCESS_QUERY_LIMITED_INFORMATION
        if h:
            try:
                buf = ctypes.create_unicode_buffer(1024)
                n = ctypes.c_ulong(len(buf))
                if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
                    return buf.value
            finally:
                k32.CloseHandle(h)
    except (AttributeError, OSError):
        pass
    return None


def process_name(pid):
    path = process_image(pid)
    return path.replace("/", "\\").rsplit("\\", 1)[-1] if path else f"pid {pid}"


# Browser engine processes other apps embed (Teams, WhatsApp, ...): they stand for their parent.
_EMBEDDED = {"msedgewebview2.exe", "cefsharp.browsersubprocess.exe", "qtwebengineprocess.exe"}


def client_pid(rows, client_port, listen_port):
    """The process at the other end of a loopback connection to our listener."""
    for st, _la, lp, ra, rp, pid in rows:
        if lp == client_port and rp == listen_port and ra == "127.0.0.1" and pid:
            return pid
    return None


def excluded_client(client_port, listen_port, exclusions, rows=None, image=None, parents=None):
    """The excluded program (its display name) that opened a connection to us, or None."""
    rows = read_table(AF_INET) if rows is None else rows
    image = image or process_name
    pid = client_pid(rows, client_port, listen_port)
    if not pid:
        return None
    exe = image(pid)
    hit = exclusions.app(exe)
    if hit or exe.lower() not in _EMBEDDED:
        return hit
    if parents is None:
        from .winlaunch import processes
        parents = {p: pp for p, pp, _n in processes() or []}
    for _ in range(4):                          # engine helper -> engine -> the app
        pid = parents.get(pid)
        if not pid:
            return None
        exe = image(pid)
        hit = exclusions.app(exe)
        if hit or exe.lower() not in _EMBEDDED:
            return hit
    return None


class ConnSnapshot:
    """Background reader of the TCP table; writes each new direct connection once."""

    def __init__(self, path, interval=5, reader=None, namer=None, own_pid=None, also=()):
        self.path, self.interval = path, interval
        self.reader = reader or read_table
        self.namer = namer or process_name
        self.own_pid = os.getpid() if own_pid is None else own_pid
        self.also = tuple(also)
        self.seen = set()
        self._lock = threading.Lock()
        self._stop = threading.Event()

    def poll(self):
        with self._lock:
            return self._poll()

    def _poll(self):
        new = []
        for fam, tag in ((AF_INET, "v4"), (AF_INET6, "v6")):
            try:
                rows = self.reader(fam)
            except Exception:           # noqa: BLE001 - diagnostics must never break a run
                continue
            for st, _la, _lp, ra, rp, pid in direct_rows(rows, self.own_pid, self.also):
                key = (pid, ra, rp)
                if key in self.seen:
                    continue
                self.seen.add(key)
                new.append(f"{time.strftime('%H:%M:%S')}  {self.namer(pid)} ({pid})  "
                           f"{ra}:{rp}  {STATES.get(st, st)}  {tag}")
        if new:
            try:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write("\n".join(new) + "\n")
            except OSError:
                pass                    # a full disk must not end the watching
        return new

    def _loop(self):
        while not self._stop.is_set():
            self.poll()
            self._stop.wait(self.interval)

    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()
        return self

    def stop(self):
        self._stop.set()
        try:
            self.poll()
        except Exception:               # noqa: BLE001
            pass


def summarize(path):
    """{program: number of direct connections} from a connections.txt."""
    out = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split("  ")
                if len(parts) >= 3:
                    name = parts[1].rsplit(" (", 1)[0]
                    out[name] = out.get(name, 0) + 1
    except OSError:
        pass
    return out
