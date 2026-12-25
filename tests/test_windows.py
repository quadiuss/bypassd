"""Windows launcher logic, run on any OS with a fake registry. No network."""
import os
import socket
import subprocess
import sys
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from bypassd import winlaunch  # noqa: E402
from bypassd.winlaunch import REG_DWORD, REG_SZ, SystemProxy  # noqa: E402

USER_SETTING = {"ProxyEnable": [0, REG_DWORD], "ProxyServer": ["corp:3128", REG_SZ],
                "ProxyOverride": None, "AutoConfigURL": ["http://wpad/proxy.pac", REG_SZ],
                "AutoDetect": [1, REG_DWORD]}


class FakeReg:
    def __init__(self, values, per_machine=False):
        self.values = dict(values)
        self.history = []
        self.runonce = {}
        self.per_machine = per_machine

    def set_runonce(self, name, cmd):
        self.runonce[name] = cmd

    def clear_runonce(self, name):
        self.runonce.pop(name, None)

    def per_machine_policy(self):
        return self.per_machine

    def read(self):
        return dict(self.values)

    def write(self, values):
        for k, v in values.items():
            self.values[k] = v
        self.history.append(dict(self.values))


def test_system_proxy_set_and_restored_exactly(tmp_path):
    reg = FakeReg(USER_SETTING)
    sp = SystemProxy(str(tmp_path), reg)
    sp.enable(4321)
    assert reg.values["ProxyEnable"] == [1, REG_DWORD]
    assert reg.values["ProxyServer"] == ["127.0.0.1:4321", REG_SZ]
    assert reg.values["AutoConfigURL"] is None          # a PAC file would win over us
    assert os.path.exists(sp.backup)
    sp.disable()
    assert reg.values == USER_SETTING
    assert not os.path.exists(sp.backup)


def test_killed_run_is_undone_by_the_next_one(tmp_path):
    reg = FakeReg(USER_SETTING)
    sp = SystemProxy(str(tmp_path), reg)
    sp.enable(4321)
    # Simulate the run dying: the backup names a process that no longer exists.
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    import json
    with open(sp.backup) as fh:
        data = json.load(fh)
    data["pid"] = dead.pid
    with open(sp.backup, "w") as fh:
        json.dump(data, fh)
    assert SystemProxy(str(tmp_path), reg).recover() is True
    assert reg.values == USER_SETTING


def test_live_holder_is_not_overridden(tmp_path):
    reg = FakeReg(USER_SETTING)
    sp = SystemProxy(str(tmp_path), reg)
    sp.enable(4321)
    holder = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        import json
        with open(sp.backup) as fh:
            data = json.load(fh)
        data["pid"], data["created"] = holder.pid, winlaunch.process_created(holder.pid)
        with open(sp.backup, "w") as fh:
            json.dump(data, fh)
        other = SystemProxy(str(tmp_path), reg)
        assert other.recover() is False                 # still in use: left alone
        with pytest.raises(RuntimeError):
            other.enable(9999)
        assert reg.values["ProxyServer"] == ["127.0.0.1:4321", REG_SZ]
    finally:
        holder.kill()


@pytest.mark.parametrize("exe,mode", [
    (r"C:\Program Files\Google\Chrome\Application\chrome.exe", "flag"),
    ("msedge.exe", "flag"),
    (r"C:\Program Files\Mozilla Firefox\firefox.exe", "system"),
    (r"C:\Program Files (x86)\Steam\steam.exe", "system"),
    (r"C:\Users\me\AppData\Local\Bloxstrap\Bloxstrap.exe", "system"),
    ("RobloxPlayerBeta.exe", "system"),
    ("curl.exe", "env"),
    ("python", "env"),
])
def test_capture_mode(exe, mode):
    assert winlaunch.capture_mode(exe) == mode


def test_force_system():
    assert winlaunch.capture_mode("curl.exe", force_system=True) == "system"


def _echo_server():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            with c:
                c.sendall(c.recv(100).upper())

    threading.Thread(target=loop, daemon=True).start()
    return srv


CHILD = r"""
import os, socket, struct, sys
host, port = os.environ["ALL_PROXY"].split("//")[1].split(":")
s = socket.create_connection((host, int(port)), timeout=10)
s.sendall(b"\x05\x01\x00"); assert s.recv(2) == b"\x05\x00"
s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", int(sys.argv[1])))
assert s.recv(10)[1] == 0
s.sendall(b"ping"); print(s.recv(10).decode())
assert os.environ["HTTPS_PROXY"].startswith("http://127.0.0.1:")
"""


def test_run_env_mode_end_to_end(tmp_path, capfd):
    """The program gets proxy variables that point at a working local proxy, and its exit code."""
    srv = _echo_server()
    try:
        rc = winlaunch.run([sys.executable, "-c", CHILD, str(srv.getsockname()[1])],
                           {"rules": []}, sd=str(tmp_path), reg=FakeReg(USER_SETTING))
    finally:
        srv.close()
    assert rc == 0
    assert "PING" in capfd.readouterr().out


def test_run_system_mode_sets_and_restores(tmp_path):
    reg = FakeReg(USER_SETTING)
    rc = winlaunch.run([sys.executable, "-c", "pass"], {"rules": []}, sd=str(tmp_path),
                       reg=reg, force_system=True)
    assert rc == 0
    assert any(v["ProxyEnable"] == [1, REG_DWORD] for v in reg.history)   # was on while running
    assert reg.values == USER_SETTING                                      # and is back
    assert not os.path.exists(os.path.join(str(tmp_path), "system-proxy-backup.json"))


def test_run_restores_after_failure(tmp_path):
    reg = FakeReg(USER_SETTING)
    rc = winlaunch.run([sys.executable, "-c", "raise SystemExit(7)"], {"rules": []},
                       sd=str(tmp_path), reg=reg, force_system=True)
    assert rc == 7
    assert reg.values == USER_SETTING


def test_turn_off_undoes_leftover(tmp_path, capsys):
    reg = FakeReg(USER_SETTING)
    sp = SystemProxy(str(tmp_path), reg)
    sp.enable(1234)
    import json
    with open(sp.backup) as fh:
        data = json.load(fh)
    data["pid"] = 999999999          # gone
    with open(sp.backup, "w") as fh:
        json.dump(data, fh)
    assert winlaunch.turn_off(str(tmp_path), reg) == 0
    assert reg.values == USER_SETTING
    assert "back to what it was" in capsys.readouterr().out


def test_resolve_presets_and_known_paths(monkeypatch, tmp_path):
    fake = tmp_path / "Steam" / "steam.exe"
    fake.parent.mkdir()
    fake.write_text("")
    monkeypatch.setattr(winlaunch, "find_steam", lambda: str(fake))
    assert winlaunch.resolve_cmd(["@steam", "-silent"]) == [str(fake), "-silent"]
    player = tmp_path / "version-1" / "RobloxPlayerBeta.exe"
    player.parent.mkdir()
    player.write_text("")
    monkeypatch.setattr(winlaunch, "find_roblox", lambda: str(player))
    assert winlaunch.resolve_cmd(["@roblox"]) == [str(player), "-app"]
    assert winlaunch.resolve_cmd(["@roblox", "roblox-player:1+launchmode:play"]) == [
        str(player), "roblox-player:1+launchmode:play"]
    monkeypatch.setattr(winlaunch, "find_roblox", lambda: None)
    with pytest.raises(SystemExit):
        winlaunch.resolve_cmd(["@roblox"])


def test_cli_windows_dispatch(monkeypatch, tmp_path):
    from bypassd import cli
    monkeypatch.setattr(cli, "IS_WINDOWS", True)
    monkeypatch.setenv("BYPASSD_CONFIG", str(tmp_path / "config.json"))
    monkeypatch.setenv("BYPASSD_STATE", str(tmp_path / "state"))
    calls = []
    monkeypatch.setattr(winlaunch, "turn_off", lambda: calls.append("off") or 0)
    monkeypatch.setattr(winlaunch, "run", lambda cmd, cfg, **k: calls.append((cmd, k.get("hold"))) or 0)
    monkeypatch.setattr(winlaunch, "locate", lambda n: r"C:\x\chrome.exe" if n == "chrome" else None)
    assert cli.main(["off"]) == 0
    assert cli.main(["on"]) == 0
    assert cli.main(["chrome", "https://krunker.io"]) == 0
    assert cli.main(["steam"]) == 0                     # preset written on first use
    assert cli.main(["desktop", "steam"]) == 0          # Linux-only: explained, not an error
    assert calls[0] == "off"
    assert calls[1] == ([], True)
    assert calls[2] == (["chrome", "https://krunker.io"], None)
    assert calls[3] == (["@steam"], None)


def test_other_tool_changed_setting_is_left_alone(tmp_path, capsys):
    """W1: a VPN client set its own proxy while bypass ran: do not overwrite it on exit."""
    reg = FakeReg(USER_SETTING)
    sp = SystemProxy(str(tmp_path), reg)
    sp.enable(4321)
    reg.values["ProxyServer"] = ["127.0.0.1:7890", REG_SZ]       # e.g. Clash took over
    sp.disable()
    assert reg.values["ProxyServer"] == ["127.0.0.1:7890", REG_SZ]
    assert not os.path.exists(sp.backup)
    assert "another program changed" in capsys.readouterr().err


def test_runonce_safety_net_set_and_cleared(tmp_path):
    """W2: while on, a RunOnce entry restores the setting after a reboot; removed on exit."""
    reg = FakeReg(USER_SETTING)
    sp = SystemProxy(str(tmp_path), reg)
    sp.enable(4321, restore_command='"pythonw.exe" -m bypassd.cli off')
    assert reg.runonce[SystemProxy.RUNONCE_NAME].endswith("bypassd.cli off")
    sp.disable()
    assert reg.runonce == {}
    assert reg.values == USER_SETTING


def test_notes_warn_about_policy_and_existing_proxy(tmp_path):
    """W4/W5."""
    reg = FakeReg({**USER_SETTING, "ProxyEnable": [1, REG_DWORD]}, per_machine=True)
    notes = SystemProxy(str(tmp_path), reg).notes()
    assert any("group policy" in n for n in notes)
    assert any("corp:3128" in n for n in notes)
    reg = FakeReg(USER_SETTING)        # disabled manual proxy, but a PAC script is set
    assert any("PAC" in n for n in SystemProxy(str(tmp_path), reg).notes())


def test_store_roblox_note_names_the_package():
    note = winlaunch.store_roblox_note("ROBLOXCORPORATION.ROBLOX_55nm5eh3cm0pr")
    assert "CheckNetIsolation LoopbackExempt -a -n=ROBLOXCORPORATION.ROBLOX_55nm5eh3cm0pr" in note


# ---------------------------------------------------------------------------- 0.6: Roblox, Steam

def test_bloxstrap_gets_player_flag(monkeypatch, tmp_path):
    blox = tmp_path / "Bloxstrap" / "Bloxstrap.exe"
    blox.parent.mkdir()
    blox.write_text("")
    monkeypatch.setattr(winlaunch, "find_roblox", lambda: str(blox))
    assert winlaunch.resolve_cmd(["@roblox"]) == [str(blox), "-player"]
    uri = "roblox-player:1+launchmode:play+placeId:1"
    assert winlaunch.resolve_cmd(["@roblox", uri]) == [str(blox), "-player", uri]
    assert winlaunch.resolve_cmd([str(blox), "-player", uri]) == [str(blox), "-player", uri]


def test_roblox_chain_is_watched():
    for exe in ("bloxstrap.exe", "fishstrap.exe", "robloxplayerbeta.exe", "robloxplayerinstaller.exe"):
        assert winlaunch.WATCH[exe] == ["RobloxPlayerInstaller.exe", "RobloxPlayerBeta.exe"]
    assert winlaunch.capture_mode("RobloxPlayerInstaller.exe") == "system"


def test_wait_handoff_survives_a_gap():
    """Installer exits, nothing runs for a moment, then the player runs, then nothing."""
    timeline = [{"RobloxPlayerInstaller.exe"}, set(), {"RobloxPlayerBeta.exe"},
                {"RobloxPlayerBeta.exe"}, set(), set(), set(), set()]
    t = {"i": 0}
    sleeps = []

    def is_running(img):
        return img in timeline[min(t["i"], len(timeline) - 1)]

    def sleep(s):
        sleeps.append(s)
        t["i"] += 1

    winlaunch.wait_handoff(winlaunch.WATCH["bloxstrap.exe"], is_running, sleep, grace=3)
    assert t["i"] == 7            # stopped only after three quiet checks following the player


def test_shutdown_steam_asks_again_and_waits():
    calls, alive = [], {"n": 25}

    def is_running(img):
        return img == "steam.exe" and alive["n"] > 0

    def sleep(_s):
        alive["n"] -= 1

    left = winlaunch.shutdown_steam(r"C:\Steam\steam.exe", is_running, sleep,
                                    popen=lambda a, **k: calls.append(a), resend=10)
    assert left == []
    assert calls == [[r"C:\Steam\steam.exe", "-shutdown"]] * 3     # asked again while starting up
    left = winlaunch.shutdown_steam("steam.exe", lambda i: i == "steamwebhelper.exe", lambda s: None,
                                    timeout=5, popen=lambda a, **k: None)
    assert left == ["steamwebhelper.exe"]


def test_proxy_override_keeps_local_and_ncsi_direct(tmp_path):
    reg = FakeReg(USER_SETTING)
    SystemProxy(str(tmp_path), reg).enable(4321)
    ov = reg.values["ProxyOverride"][0].split(";")
    for item in ("<local>", "10.*", "192.168.*", "169.254.*", "172.16.*", "172.31.*",
                 "www.msftconnecttest.com"):
        assert item in ov
    assert "172.32.*" not in ov


class RunReg(FakeReg):
    def __init__(self, run=None):
        super().__init__(USER_SETTING)
        self.run = dict(run or {})

    def get_run(self, name):
        return self.run.get(name)

    def set_run(self, name, cmd):
        if cmd is None:
            self.run.pop(name, None)
        else:
            self.run[name] = cmd


def test_autostart_sets_steam_entry_aside_and_restores_it(tmp_path):
    orig = r'"C:\Program Files (x86)\Steam\steam.exe" -silent'
    reg = RunReg({"Steam": orig})
    ours = '"pythonw.exe" -m bypassd steam -silent'
    sd = str(tmp_path)
    winlaunch.autostart_on("steam", sd, reg, command=ours)
    assert reg.run == {"bypass-steam": ours}             # Steam would otherwise start twice
    assert winlaunch.autostart_status(sd, reg) == "on"
    winlaunch.autostart_on("steam", sd, reg, command=ours)               # twice: original kept
    reg.run["Steam"] = orig                                               # Steam wrote it back
    assert winlaunch.autostart_status(sd, reg) == "twice"
    assert winlaunch.autostart_reassert(sd, reg) is True
    assert reg.run == {"bypass-steam": ours}
    winlaunch.autostart_off(sd, reg)
    assert reg.run == {"Steam": orig}
    assert winlaunch.autostart_status(sd, reg) == "off"


def test_autostart_off_keeps_a_newer_steam_entry(tmp_path):
    reg = RunReg({"Steam": "old"})
    winlaunch.autostart_on("steam", str(tmp_path), reg, command="x -m bypassd steam -silent")
    reg.run["Steam"] = "new"            # user changed Steam's setting meanwhile
    winlaunch.autostart_off(str(tmp_path), reg)
    assert reg.run == {"Steam": "new"}


def test_autostart_without_previous_entry_removes_ours(tmp_path):
    reg = RunReg()
    winlaunch.autostart_on("steam", str(tmp_path), reg, command="x -m bypassd steam -silent")
    winlaunch.autostart_off(str(tmp_path), reg)
    assert reg.run == {}


# ---------------------------------------------------------------------------- 0.6: direct connections

def _table4(rows):
    import struct
    out = struct.pack("<I", len(rows))
    for st, la, lp, ra, rp, pid in rows:
        out += struct.pack("<IIIIII", st, struct.unpack("<I", socket.inet_aton(la))[0],
                           socket.htons(lp), struct.unpack("<I", socket.inet_aton(ra))[0],
                           socket.htons(rp), pid)
    return out


def _table6(rows):
    import struct
    out = struct.pack("<I", len(rows))
    for st, la, lp, ra, rp, pid in rows:
        out += struct.pack("<16sII16sIIII", socket.inet_pton(socket.AF_INET6, la), 0, socket.htons(lp),
                           socket.inet_pton(socket.AF_INET6, ra), 0, socket.htons(rp), st, pid)
    return out


def test_tcp_table_parsing_and_direct_filter(tmp_path):
    from bypassd import wintcp
    rows4 = [(5, "10.0.0.5", 50000, "23.1.2.3", 443, 100),      # direct to the web: listed
             (5, "127.0.0.1", 50001, "127.0.0.1", 6000, 100),   # to our proxy: not listed
             (5, "10.0.0.5", 50002, "23.1.2.3", 443, 7),        # bypass itself: not listed
             (2, "0.0.0.0", 443, "0.0.0.0", 0, 100),            # listening: not listed
             (5, "10.0.0.5", 50003, "23.1.2.3", 27020, 100)]    # other port: not listed
    parsed = wintcp.parse_table(_table4(rows4), wintcp.AF_INET)
    assert parsed == rows4
    assert wintcp.direct_rows(parsed, own_pid=7) == [rows4[0]]
    rows6 = [(3, "2001:db8::5", 50000, "2606:4700::1", 443, 200), (5, "::1", 1, "::1", 443, 200)]
    parsed6 = wintcp.parse_table(_table6(rows6), wintcp.AF_INET6)
    assert parsed6 == rows6
    assert wintcp.direct_rows(parsed6, own_pid=7) == [rows6[0]]

    tables = {wintcp.AF_INET: parsed, wintcp.AF_INET6: parsed6}
    path = str(tmp_path / "connections.txt")
    snap = wintcp.ConnSnapshot(path, reader=tables.get, namer=lambda pid: f"app{pid}.exe", own_pid=7)
    assert len(snap.poll()) == 2
    assert snap.poll() == []                                    # each connection written once
    assert wintcp.summarize(path) == {"app100.exe": 1, "app200.exe": 1}


# ---------------------------------------------------------------------------- 0.6: plain HTTP proxy

def _http_origin(name):
    """Keep-alive HTTP/1.1 server: /len, /chunked, /close (no length), HEAD."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    seen = []

    def conn(c):
        from bypassd.frontproxy import _Reader
        rd = _Reader(c)
        try:
            while True:
                head = rd.head()
                line = head.split("\r\n")[0]
                host = [h for h in head.split("\r\n") if h.lower().startswith("host:")]
                seen.append((line, host[0] if host else None))
                method, path, _ = line.split(" ")
                body = f"{name}{path}".encode()
                if path == "/chunked":
                    c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                              + b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n")
                elif path == "/close":
                    c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + body)
                    c.close()
                    return
                else:
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)
                              + (b"" if method == "HEAD" else body))
        except (ConnectionError, OSError, ValueError):
            pass
        finally:
            c.close()

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=conn, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv, seen


def _read_response(rd, head_only=False):
    from bypassd.frontproxy import _Headers, _copy_body
    head = rd.head()
    hdr = _Headers(head.split("\r\n")[1:])
    if head_only:
        return head, b""
    sink = []

    class S:
        def sendall(self, d):
            sink.append(d)
    _copy_body(rd, S(), hdr, request=False)
    return head, b"".join(sink)


def test_frontproxy_plain_http_keepalive_two_hosts(tmp_path):
    from bypassd.frontproxy import FrontProxy, _Reader
    from bypassd.policy import DEFAULTS
    a, seen_a = _http_origin("A")
    b, seen_b = _http_origin("B")
    px = FrontProxy({**DEFAULTS, "rules": []}, str(tmp_path))
    port = px.start()
    try:
        c = socket.create_connection(("127.0.0.1", port), timeout=10)
        rd = _Reader(c)
        pa, pb = a.getsockname()[1], b.getsockname()[1]

        def get(p, path, method="GET"):
            c.sendall(f"{method} http://127.0.0.1:{p}{path} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n"
                      f"Proxy-Connection: keep-alive\r\n\r\n".encode())
            return _read_response(rd, head_only=(method == "HEAD"))

        assert get(pa, "/one")[1] == b"A/one"
        assert get(pb, "/two")[1] == b"B/two"             # second host on the same connection
        assert get(pa, "/chunked")[1] == b"9\r\nA/chunked\r\n0\r\n\r\n"   # framing passed on as is
        assert get(pa, "/x", "HEAD")[0].startswith("HTTP/1.1 200")
        assert get(pb, "/three")[1] == b"B/three"
        assert len({ln for ln, _ in seen_a}) == 3 and seen_a[0] == ("GET /one HTTP/1.1", "Host: 127.0.0.1:%d" % pa)
        assert all(not ln.startswith("GET http") for ln, _ in seen_a + seen_b)   # origin form
        c.close()
    finally:
        px.stop()
        a.close()
        b.close()


def test_frontproxy_plain_http_close_delimited_and_sinkhole(tmp_path):
    from bypassd.frontproxy import FrontProxy, _Reader
    from bypassd.policy import DEFAULTS
    a, _ = _http_origin("A")
    px = FrontProxy({**DEFAULTS, "rules": []}, str(tmp_path))
    port = px.start()
    try:
        pa = a.getsockname()[1]
        c = socket.create_connection(("127.0.0.1", port), timeout=10)
        c.sendall(f"GET http://127.0.0.1:{pa}/close HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        data = b""
        while True:
            d = c.recv(4096)
            if not d:
                break
            data += d
        assert data.endswith(b"A/close")                 # body ends where the connection ends
        c.close()
        c = socket.create_connection(("127.0.0.1", port), timeout=10)
        c.sendall(b"GET http://0.0.0.0/ HTTP/1.1\r\nHost: 0.0.0.0\r\n\r\n")
        assert _Reader(c).head().startswith("HTTP/1.1 502")
        c.close()
    finally:
        px.stop()
        a.close()


# ---------------------------------------------------------------------------- 0.6: bypass report

def test_redaction():
    from bypassd.report import redact
    text = ("C:\\Users\\Asha\\AppData\\Local\\Roblox user=asha steamid 76561198012345678 [U:1:52079950] "
            "Authorization: Bearer abc.def token=SECRET123&x=1 mail asha@example.edu "
            "cookie: .ROBLOSECURITY=_|WARNING:-DO-NOT-SHARE-THIS "
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig "
            '"userId":12345 store.steampowered.com:443 -> split (raced head8, 0.33s) '
            'joinScriptUrl ticket={"UserId"%3a98765%2c"UserName"%3a"Kumaran"%2c"DisplayName"%3a"KK"} '
            'avatar-fetch%2f%3fplaceId%3d1%26userId%3d55555 local address (10.217.45.67:38835) '
            'server 162.254.195.69:27018')
    out = redact(text, names=["C:\\Users\\Asha", "Asha", "10.217.45.67"])
    for secret in ("Asha", "asha", "76561198012345678", "52079950", "SECRET123", "abc.def",
                   "example.edu", "DO-NOT-SHARE", "eyJhbGci", "12345", "98765", "Kumaran", "55555",
                   "10.217.45.67"):
        assert secret not in out, secret
    assert "store.steampowered.com:443 -> split (raced head8, 0.33s)" in out
    assert "162.254.195.69:27018" in out                 # server addresses stay


def test_report_zip(tmp_path):
    import json
    import zipfile
    from bypassd import report
    sd = tmp_path / "state"
    for i, name in enumerate(("20261101-100000-a", "20261102-100000-b", "20261103-100000-c",
                              "20261104-100000-d")):
        d = sd / "runs" / name
        d.mkdir(parents=True)
        (d / "proxy.log").write_text("10:00:00 [bypassd] store.steampowered.com:443 -> split (raced head8)\n"
                                     "10:00:01 [bypassd] store.steampowered.com:443 -> split now uses tls1\n"
                                     "token=abcdef\n")
        os.utime(d, (1_000_000 + i, 1_000_000 + i))
    last = sd / "runs" / "20261104-100000-d"
    (last / "connections.txt").write_text("10:00:01  EasyAntiCheat.exe (42)  1.2.3.4:443  ESTABLISHED  v4\n")
    (sd / "verdicts.json").write_text("{}")
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"rules": [{"domains": ["steampowered.com"]}], "other": "x"}))
    path, summary = report.build(str(sd), str(cfg), doctor=lambda: print("doctor ran"), names=[])
    assert any("EasyAntiCheat.exe (1)" in ln for ln in summary)
    assert summary[-2].startswith("run 20261104-100000-d: 1 split;")   # "now uses" is not a connection
    names = zipfile.ZipFile(path).namelist()
    assert "bypass-report/runs/20261104-100000-d/connections.txt" in names
    assert not any("20261101" in n for n in names)               # only the last 3 runs
    z = zipfile.ZipFile(path)
    assert z.read("bypass-report/doctor.txt") == b"doctor ran\n"
    assert b"abcdef" not in z.read("bypass-report/runs/20261104-100000-d/proxy.log")
    assert "other" not in json.loads(z.read("bypass-report/config.json"))


def test_frontproxy_retries_only_safe_requests_on_closed_upstream(tmp_path):
    """The origin answers one request per connection, then closes without saying so."""
    from bypassd.frontproxy import FrontProxy, _Reader
    from bypassd.policy import DEFAULTS
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    hits = []

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            with c:
                try:
                    line = _Reader(c).head().split("\r\n")[0]
                except (ConnectionError, OSError):
                    continue
                hits.append(line)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                import time as _t
                _t.sleep(0.2)

    threading.Thread(target=loop, daemon=True).start()
    px = FrontProxy({**DEFAULTS, "rules": []}, str(tmp_path))
    port = px.start()
    po = srv.getsockname()[1]
    try:
        c = socket.create_connection(("127.0.0.1", port), timeout=10)
        rd = _Reader(c)
        for _ in range(2):              # the second GET finds the kept upstream closed: retried
            c.sendall(f"GET http://127.0.0.1:{po}/g HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            assert _read_response(rd)[1] == b"ok"
            import time as _t
            _t.sleep(0.4)
        c.sendall(f"POST http://127.0.0.1:{po}/p HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n".encode())
        with pytest.raises((ConnectionError, OSError)):
            _read_response(rd)          # not sent twice: the client sees the failure instead
        assert [h.split(" ")[0] for h in hits] == ["GET", "GET"]
    finally:
        px.stop()
        srv.close()


def test_refused_run_leaves_no_run_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(winlaunch, "running", lambda image: True)       # Steam already open
    monkeypatch.setattr(winlaunch, "other_instances", lambda image: [1234])
    with pytest.raises(SystemExit) as e:
        winlaunch.run([r"C:\Steam\steam.exe"], {"rules": []}, sd=str(tmp_path), reg=FakeReg(USER_SETTING))
    assert "bypass --restart steam" in str(e.value)
    assert os.listdir(tmp_path / "runs") == []


def test_runs_are_pruned_but_live_and_recent_ones_kept(tmp_path):
    import time as _t
    runs = tmp_path / "runs"
    old = _t.time() - 3 * 86400
    for i in range(20):
        d = runs / f"2026110{i:02d}-old"
        d.mkdir(parents=True)
        (d / "proxy.log").write_text("x")
        os.utime(d / "proxy.log", (old + i, old + i))
        os.utime(d, (old + i, old + i))
    live = runs / "20261101-live"
    live.mkdir()
    (live / ".active").write_text("")
    for f in (live / ".active", live):
        os.utime(f, (old - 10, old - 10))
    winlaunch._runs(str(tmp_path), keep=15)
    left = sorted(os.listdir(runs))
    assert "20261101-live" in left                      # still going: kept
    assert len(left) == 16                              # 15 newest + the live one


# ---------------------------------------------------------------- the app's own window vs the user's browser

PROCS = [(10, 1, "msedge.exe"), (11, 10, "msedge.exe"), (12, 10, "msedge.exe"),   # the Bypass window
         (20, 1, "msedge.exe"), (21, 20, "msedge.exe"),                          # the user's Edge
         (30, 1, "steam.exe")]
CMDS = {10: r'"msedge.exe" --app=http://127.0.0.1:5000/ --user-data-dir=C:\U\AppData\Local\bypassd\gui-window',
        11: "msedge.exe --type=renderer", 12: "msedge.exe --type=gpu-process",
        20: "msedge.exe --no-startup-window --win-session-start", 21: "msedge.exe --type=renderer"}


def test_the_bypass_window_is_not_the_users_edge():
    pids = winlaunch.other_instances("msedge.exe", PROCS, lambda p: CMDS.get(p, ""))
    assert pids == [20, 21]
    only_ours = [p for p in PROCS if p[0] in (10, 11, 12)]
    assert winlaunch.other_instances("msedge.exe", only_ours, lambda p: CMDS.get(p, "")) == []
    assert winlaunch.other_instances("steam.exe", PROCS, lambda p: CMDS.get(p, "")) == [30]


def test_close_instances_graceful_then_forced():
    alive = {20, 21}
    kills = []

    def kill(args):
        kills.append(args)
        if args[0] == "/F":
            alive.discard(int(args[2]))
        elif args[1] == "20":
            pass                                   # background Edge: no window, ignores the close
    left = winlaunch.close_instances("msedge.exe", find=lambda: sorted(alive), kill=kill,
                                     sleep=lambda s: None, timeout=2)
    assert left == []
    assert ["/PID", "20"] in kills and ["/F", "/PID", "20"] in kills


def _pe(subsystem):
    pe = 0x80
    head = bytearray(512)
    head[:2] = b"MZ"
    head[0x3C:0x40] = pe.to_bytes(4, "little")
    head[pe:pe + 4] = b"PE\0\0"
    head[pe + 24 + 68:pe + 24 + 70] = subsystem.to_bytes(2, "little")
    return bytes(head)


def test_pe_subsystem_tells_gui_from_console(tmp_path):
    for sub in (2, 3):
        f = tmp_path / f"p{sub}.exe"
        f.write_bytes(_pe(sub))
        assert winlaunch.pe_subsystem(str(f)) == sub
    (tmp_path / "x.exe").write_text("not a program")
    assert winlaunch.pe_subsystem(str(tmp_path / "x.exe")) is None
    assert winlaunch.pe_subsystem(str(tmp_path / "missing.exe")) is None


def test_launcher_handoff_follows_the_programs_it_started():
    # Update.exe (10) starts Discord.exe (11), which starts a helper (12); then Update.exe exits.
    created = {10: 100, 11: 110, 12: 120}
    snaps = [[(10, 1, "Update.exe"), (11, 10, "Discord.exe"), (13, 10, "msedge.exe")],
             [(11, 10, "Discord.exe"), (12, 11, "Discord.exe")],
             [(12, 11, "Discord.exe")]]
    d = winlaunch.Descendants(10, snapshot=lambda: snaps[0], created=lambda p: created.get(p))
    created[13] = 130
    d.update()
    assert d.running() == [11]                     # the browser it opened is not part of it
    d.snapshot = lambda: snaps[1]
    d.update()
    assert d.running() == [11, 12]
    ticks = []

    def sleep(_s):
        ticks.append(1)
        if len(ticks) == 2:
            created.pop(11)
        if len(ticks) == 3:
            created.pop(12)
    d.snapshot = lambda: snaps[2]
    assert winlaunch.wait_descendants(d, sleep=sleep) is True and len(ticks) == 3
    stuck = winlaunch.Descendants(5, snapshot=lambda: [], created=lambda p: 1)
    assert winlaunch.wait_descendants(stuck, stop=lambda: True) is False


def test_reused_pids_are_never_adopted_or_closed():
    # The launcher (10, created at 100) exits; Windows reuses PID 10 for an unrelated program.
    created = {10: 100, 11: 110, 20: 50}
    d = winlaunch.Descendants(10, snapshot=lambda: [(20, 10, "notepad.exe")], created=lambda p: created.get(p))
    d.update()
    assert d.running() == []                       # 20 is older than its "parent": not ours
    d.snapshot = lambda: [(11, 10, "Game.exe")]
    d.update()
    assert d.running() == [11]
    created[11] = 999                              # 11 exited and the number was reused
    assert d.running() == []


def test_close_app_also_closes_what_a_launcher_started(monkeypatch):
    kills = []
    alive = {11}
    monkeypatch.setattr(winlaunch, "pid_alive", lambda p: p in alive)

    def kill(args):
        kills.append(args)
        alive.discard(11)
    r = winlaunch.close_app(r"C:\x\Update.exe", None, is_running=lambda i: False, sleep=lambda s: None,
                            kill=kill, extra=[11])
    assert r == "closed" and ["/PID", "11"] in kills


# ---------------------------------------------------------------- Microsoft Store apps and All apps

def test_store_apps_allow_records_and_undo_removes_only_ours(tmp_path):
    from bypassd import winstore
    sd = str(tmp_path)
    a, b, c = ("S-1-15-2-1-2-3-4-5-6-7", "S-1-15-2-1-2-3-4-5-6-8", "S-1-15-2-1-2-3-4-5-6-9")
    scripts = []

    def runner(path):
        scripts.append(open(path).read())
        return 0
    # c was exempted already by another tool (Fiddler): left alone.
    assert winstore.allow(sd, runner=runner, apps={a: "Store", b: "Xbox", c: "Mail"}, already={c}) == "allowed"
    assert f"-a '-p={a}'" in scripts[0] and f"-p={b}" in scripts[0] and c not in scripts[0]
    assert winstore.recorded(sd) == {a, b}
    assert winstore.undo(sd, runner=runner) == "off"
    assert f"-d '-p={a}'" in scripts[1] and c not in scripts[1]
    assert winstore.recorded(sd) == set()
    assert winstore.undo(sd, runner=runner) == "nothing" and len(scripts) == 2   # nothing left to undo


def test_store_apps_declined_prompt_changes_nothing(tmp_path):
    from bypassd import winstore
    sd = str(tmp_path)
    r = winstore.allow(sd, runner=lambda p: None, apps={"S-1-15-2-1-2-3-4-5-6-7": "Store"}, already=set())
    assert r == "declined" and winstore.recorded(sd) == set()


def test_store_apps_script_takes_only_real_sids(tmp_path):
    from bypassd import winstore
    seen = []
    winstore.allow(str(tmp_path), runner=lambda p: seen.append(open(p).read()) or 0,
                   apps={"S-1-15-2-1-2-3-4-5-6-7": "ok", "S-1-15-2-1'; Remove-Item C:\\ -Recurse; '": "bad"},
                   already=set())
    assert "Remove-Item" not in seen[0]


def test_store_apps_bookkeeping_when_windows_cannot_be_read(tmp_path):
    from bypassd import winstore
    sd = str(tmp_path)
    a, b = "S-1-15-2-1-2-3-4-5-6-7", "S-1-15-2-1-2-3-4-5-6-8"
    # The list of exempted apps cannot be read before: change nothing (can't tell ours apart).
    assert winstore.allow(sd, runner=lambda p: 0, apps={a: "x"}, check=lambda: None) == "failed"
    assert winstore.recorded(sd) == set()
    # It can't be read afterwards: record everything asked for, so undo can remove it.
    reads = iter([set(), None])
    assert winstore.allow(sd, runner=lambda p: 0, apps={a: "x", b: "y"}, check=lambda: next(reads)) == "failed"
    assert winstore.recorded(sd) == {a, b}
    # Undo that removed only one: the other stays recorded.
    assert winstore.undo(sd, runner=lambda p: 0, check=lambda: {b}) == "failed"
    assert winstore.recorded(sd) == {b}
    assert winstore.undo(sd, runner=lambda p: 0, check=lambda: set()) == "off"
    assert winstore.recorded(sd) == set()


# ---------------------------------------------------------------- exclusions and the exception list

def test_override_keeps_the_users_exceptions_and_follows_the_list(tmp_path):
    mine = {**USER_SETTING, "ProxyOverride": ["intranet.corp;*.lab;<local>", REG_SZ]}
    reg = FakeReg(mine)
    sp = SystemProxy(str(tmp_path), reg)
    sp.enable(4321, extra=["example.edu", "*.example.edu"])
    ov = reg.values["ProxyOverride"][0].split(";")
    assert {"intranet.corp", "*.lab", "example.edu", "*.example.edu", "10.*"} <= set(ov)
    assert ov.count("<local>") == 1
    assert sp.update_override(["other.example"])
    ov = reg.values["ProxyOverride"][0].split(";")
    assert "other.example" in ov and "example.edu" not in ov and "intranet.corp" in ov
    reg.values["ProxyServer"] = ["vpn:1", REG_SZ]            # a VPN client took over: hands off
    assert not sp.update_override(["x.example"])
    reg.values["ProxyServer"] = ["127.0.0.1:4321", REG_SZ]
    sp.disable()
    assert reg.values == mine


def test_a_reused_process_id_does_not_hold_the_setting(tmp_path):
    import json
    reg = FakeReg(USER_SETTING)
    sp = SystemProxy(str(tmp_path), reg)
    sp.enable(4321)
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        data = json.load(open(sp.backup))
        data["pid"], data["created"] = other.pid, 12345      # the run is gone; its number is not
        json.dump(data, open(sp.backup, "w"))
        assert SystemProxy(str(tmp_path), reg).holder() is None
        assert SystemProxy(str(tmp_path), reg).recover() is True
        assert reg.values == USER_SETTING
    finally:
        other.kill()


def test_excluded_program_is_found_behind_its_embedded_browser():
    from bypassd import wintcp
    from bypassd.exclusions import Exclusions
    ex = Exclusions({"apps": [{"exe": "Teams.exe", "name": "Teams"}]})
    rows = [(5, "127.0.0.1", 50000, "127.0.0.1", 8080, 30), (5, "127.0.0.1", 8080, "127.0.0.1", 50000, 1),
            (5, "127.0.0.1", 50001, "127.0.0.1", 8080, 40), (5, "127.0.0.1", 50002, "127.0.0.1", 8080, 50)]
    names = {10: "teams.exe", 20: "msedgewebview2.exe", 30: "msedgewebview2.exe", 40: "chrome.exe", 50: "msedgewebview2.exe"}
    parents = {30: 20, 20: 10, 40: 10, 50: 99}
    find = lambda port: wintcp.excluded_client(port, 8080, ex, rows, lambda p: names.get(p, "x.exe"), parents)  # noqa: E731
    assert find(50000) == "Teams"
    assert find(50001) is None                 # a browser it opened is its own program
    assert find(50002) is None and find(1) is None
