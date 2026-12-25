"""The desktop app (bypassd.gui): log-based status, error wording, sessions run as real bypass
commands, the local API and its access checks, and the Stop path. Runs on any OS; the real
connection used is a local test server (no internet)."""
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from bypassd import winlaunch  # noqa: E402
from bypassd.gui import catalog, checks, sessions  # noqa: E402
from bypassd.gui.prefs import Prefs  # noqa: E402
from bypassd.gui.server import App, serve, split_args  # noqa: E402
from bypassd.sessionlink import Link, read_status  # noqa: E402

from test_windows import USER_SETTING, FakeReg, RunReg  # noqa: E402

IS_WINDOWS = sys.platform == "win32"


# ---------------------------------------------------------------------------- log status

class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_status_waits_for_real_connections():
    w = sessions.LogWatch(clock=Clock())
    w.feed("12:00:00 [bypassd] proxy on 127.0.0.1:5000 (SOCKS5 and HTTP)\n")
    assert w.state("Steam", 5)[0] == "checking"       # a started program is not "connected"
    w.feed("12:00:01 [bypassd] example.com:443 -> passthrough (no rule)\n")
    level, label, _ = w.state("Steam", 5)
    assert (level, label) == ("connected", "Connected")


def test_status_alternative_and_problems():
    clock = Clock()
    w = sessions.LogWatch(clock=clock)
    w.feed("12:00:01 [bypassd] store.steampowered.com:443 -> split (raced tcp1, 0.30s)\n"
           "12:00:02 [bypassd] store.steampowered.com:443 -> split now uses tls1\n")
    assert w.counts == {"alternative": 1}             # "now uses" is not a second connection
    assert w.state("Steam", 5)[1] == "Using an alternative connection"
    w.feed("".join(f"12:00:0{i} [bypassd] x{i}.example:443 unreachable: every split attempt was reset\n"
                   for i in range(4)))
    assert w.state("Steam", 5)[0] == "problem"
    clock.t += 600                                    # failures age out of the window
    assert w.state("Steam", 5)[0] == "alternative"


def test_status_partial_lines_and_hint():
    w = sessions.LogWatch(clock=Clock())
    w.feed("12:00:01 [bypassd] a.com:443 -> tun")
    assert not w.counts
    w.feed("nel via tor (rule)\n")
    assert w.counts == {"tor": 1}
    w2 = sessions.LogWatch(clock=Clock())
    assert "Windows proxy setting" in w2.state("App", 60)[2]   # long silence: say what to try


def test_relay_refused_counts_as_failure():
    w = sessions.LogWatch(clock=Clock())
    w.feed("12:00:01 [bypassd] dmx.upc.ubisoft.com: relay refused: the upstream certificate is not valid\n")
    assert w.failed == 1


# ---------------------------------------------------------------------------- errors

def test_last_message_skips_routine_lines():
    out = ("bypass: starting steam.exe - the Windows proxy setting is on until it closes\n"
           "bypass: Steam is already open outside bypass (it starts with Windows by default),\n"
           "        so a new window would only reconnect to it. Either:\n"
           "bypass: details in C:\\x\\proxy.log\n")
    msg = sessions.last_message(out)
    assert msg.startswith("Steam is already open outside bypass")
    p = sessions.explain(msg, "Steam")
    assert p["action"] == "restart"


def test_explain_hides_command_line_advice():
    p = sessions.explain("something odd happened; run: bypass relay --repair", "App")
    assert "bypass relay" not in p["text"]
    assert sessions.explain("", "Roblox")["text"].startswith("Bypass stopped unexpectedly")


# ---------------------------------------------------------------------------- prefs, args, paths

def test_prefs_validate_and_recent(tmp_path):
    p = Prefs(str(tmp_path / "gui.json"))
    with pytest.raises(ValueError):
        p.set(theme="purple")
    with pytest.raises(KeyError):
        p.set(nonsense=1)
    for i in range(15):
        p.add_recent({"name": f"a{i}", "path": f"/a{i}", "args": ""})
    p.add_recent({"name": "a3", "path": "/a3", "args": ""})
    assert [r["path"] for r in p["recent"]][:2] == ["/a3", "/a14"] and len(p["recent"]) == 12
    p.add_recent({"name": "Mine", "path": "/mine", "args": ""}, force=True)    # added with "Add an app"
    p.add_recent({"name": "mine", "path": "/mine", "args": ""})               # later opened: keeps its name
    assert p["recent"][0]["name"] == "Mine" and p["recent"][0]["added"]
    p.set(remember_recent=False)
    assert [r["path"] for r in p["recent"]] == ["/mine"]                     # added apps stay
    p.add_recent({"name": "b", "path": "/b", "args": ""})
    assert [r["path"] for r in Prefs(str(tmp_path / "gui.json"))["recent"]] == ["/mine"]


def test_split_args():
    assert split_args('-silent "C:\\Program Files\\x" --a=1') == ["-silent", "C:\\Program Files\\x", "--a=1"]
    assert split_args("") == []
    with pytest.raises(ValueError):
        split_args("a\0b")


def test_validate_path(tmp_path):
    assert catalog.validate_path("") and catalog.validate_path(str(tmp_path / "nope"))
    f = tmp_path / ("tool.exe" if IS_WINDOWS else "tool")
    f.write_text("x")
    if not IS_WINDOWS:
        assert catalog.validate_path(str(f))          # not executable
        f.chmod(0o755)
    assert catalog.validate_path(str(f)) is None


# ---------------------------------------------------------------------------- Windows pieces (fakes)

def test_wait_handoff_stops_on_request():
    calls = []
    assert winlaunch.wait_handoff(["x.exe"], is_running=lambda i: True, sleep=calls.append,
                                  stop=lambda: len(calls) >= 3) is False


class FakeChild:
    def __init__(self, exits_after=None):
        self.pid, self.n, self.exits_after = 4242, 0, exits_after

    def poll(self):
        self.n += 1
        return 0 if self.exits_after is not None and self.n > self.exits_after else None


def test_close_app_graceful_then_forced():
    kills = []
    r = winlaunch.close_app(r"C:\x\chrome.exe", FakeChild(exits_after=3), is_running=lambda i: False,
                            sleep=lambda s: None, kill=kills.append)
    assert r == "closed" and kills == [["/PID", "4242"]]                # never /F when it closes
    kills.clear()
    r = winlaunch.close_app(r"C:\x\chrome.exe", FakeChild(), is_running=lambda i: False,
                            sleep=lambda s: None, kill=kills.append, timeout=3)
    assert r == "forced" and kills[-1] == ["/F", "/PID", "4242"]
    assert not any("/T" in k for k in kills)        # a tree kill would include a browser it opened


def test_close_app_launcher_closes_the_handed_over_program():
    kills = []
    alive = {"RobloxPlayerBeta.exe": True}
    winlaunch.close_app(r"C:\x\Bloxstrap.exe", FakeChild(exits_after=0), is_running=lambda i: alive.get(i, False),
                        sleep=lambda s: alive.update({"RobloxPlayerBeta.exe": False}), kill=kills.append)
    assert ["/IM", "RobloxPlayerBeta.exe"] in kills and not any("/F" in k for k in kills)


def test_close_app_never_forces_steam():
    r = winlaunch.close_app(r"C:\Steam\steam.exe", None, steam_shutdown=lambda *a, **k: ["steam.exe"])
    assert r == "left"


class IgnoringReg(FakeReg):
    """A policy-controlled setting: writes are silently ignored."""

    def write(self, values):
        self.history.append(dict(values))


def test_system_proxy_refuses_a_setting_that_did_not_take(tmp_path):
    reg = IgnoringReg(USER_SETTING)
    sp = winlaunch.SystemProxy(str(tmp_path), reg)
    with pytest.raises(RuntimeError, match="did not accept"):
        sp.enable(4321)
    assert not os.path.exists(sp.backup)


def test_leftover_and_restore(tmp_path):
    reg = FakeReg(USER_SETTING)
    sp = winlaunch.SystemProxy(str(tmp_path), reg)
    sp.enable(4321)
    data = json.load(open(sp.backup))
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    data["pid"] = dead.pid
    json.dump(data, open(sp.backup, "w"))
    assert checks.leftover_proxy(str(tmp_path), reg) is True
    assert checks.restore_proxy(str(tmp_path), reg) == "restored"
    assert reg.values == USER_SETTING
    assert checks.leftover_proxy(str(tmp_path), reg) is False
    assert checks.restore_proxy(str(tmp_path), reg) == "nothing"


# ---------------------------------------------------------------------------- link file

def test_link_inactive_without_env(monkeypatch, tmp_path):
    monkeypatch.delenv("BYPASSD_SESSION_STATUS", raising=False)
    link = Link.from_env()
    link.update(phase="x")
    assert not link.active and not link.stop_requested()
    link = Link(str(tmp_path / "s.json"), str(tmp_path / "stop"))
    link.update(phase="running", pid=1)
    assert read_status(str(tmp_path / "s.json"))["phase"] == "running"
    (tmp_path / "stop").write_text("")
    assert link.stop_requested()


# ---------------------------------------------------------------------------- real sessions

class Upstream:
    """A local plain TCP server the test app talks to through bypass."""

    def __init__(self):
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(16)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            try:
                c.recv(1024)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            finally:
                c.close()


APP = r'''
import os, socket, sys, time, urllib.parse
p = urllib.parse.urlparse(os.environ["HTTPS_PROXY"])
for _ in range(600):
    try:
        s = socket.create_connection((p.hostname, p.port), timeout=5)
        s.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: x\r\n\r\n" % int(sys.argv[1]))
        s.recv(1024)
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        s.recv(1024)
        s.close()
    except OSError:
        pass
    time.sleep(0.5)
'''


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("BYPASSD_STATE", str(tmp_path / "state"))
    monkeypatch.setenv("BYPASSD_CONFIG", str(tmp_path / "cfg" / "config.json"))
    app = tmp_path / "netapp.py"
    app.write_text(APP)
    return tmp_path, str(app)


def wait_for(cond, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        v = cond()
        if v:
            return v
        time.sleep(0.25)
    raise AssertionError("timed out")


def _spec(app, port):
    # --host-net: the run takes the Windows code path (proxy variables) on any OS.
    return {"name": "Netapp", "key": "netapp", "cmd": [sys.executable, app, str(port)],
            "path": sys.executable, "args": [], "scope": "app", "extra_flags": ["--host-net"]}


def test_session_connects_and_stops_cleanly(env):
    tmp, app = env
    up = Upstream()
    m = sessions.Manager(str(tmp / "state"))
    s = m.start(_spec(app, up.port))
    d = wait_for(lambda: (lambda d: d if d["state"]["level"] == "connected" else None)(s.to_dict()))
    assert d["counts"].get("direct", 0) >= 1 and d["port"]
    run_dir = s.status["run_dir"]
    with pytest.raises(ValueError):
        m.start(_spec(app, up.port))                  # the same app twice
    m.stop(s.id)
    d = wait_for(lambda: (lambda d: d if d["phase"] == "done" else None)(s.to_dict()), timeout=60)
    assert d["state"]["level"] == "stopped"
    assert read_status(os.path.join(s.folder, "status.json"))["phase"] == "done"
    assert not os.path.exists(os.path.join(run_dir, ".active"))   # the run cleaned up itself
    assert any(x["text"].startswith("Started Netapp") for x in m.activity)


def test_session_that_cannot_start_explains_why(env):
    tmp, _ = env
    m = sessions.Manager(str(tmp / "state"))
    s = m.start({"name": "Ghost", "key": "ghost", "cmd": [str(tmp / "missing.exe")], "args": [],
                 "scope": "app", "extra_flags": ["--host-net"]})
    d = wait_for(lambda: (lambda d: d if d["phase"] == "done" else None)(s.to_dict()))
    assert d["state"]["level"] == "failed" and d["state"]["detail"]


def test_sessions_survive_an_app_restart(env):
    tmp, app = env
    up = Upstream()
    m = sessions.Manager(str(tmp / "state"))
    s = m.start(_spec(app, up.port))
    wait_for(lambda: s.status.get("phase") == "running")
    m2 = sessions.Manager(str(tmp / "state"))          # the app crashed and was opened again
    assert s.id in m2.sessions
    m2.stop(s.id)
    wait_for(lambda: not s.alive(), timeout=60)


# ---------------------------------------------------------------------------- the local API

def _req(port, path, token=None, body=None, host=None, ctype="application/json"):
    headers = {}
    if token:
        headers["X-Bypass-Token"] = token
    if host:
        headers["Host"] = host
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = ctype
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, r.read(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers


@pytest.fixture
def server(env):
    tmp, app = env
    a = App(str(tmp / "state"), str(tmp / "cfg" / "config.json"), str(tmp / "cfg" / "gui.json"),
            reg=RunReg(), extra_flags=["--host-net"])
    httpd, port, token = serve(a)
    yield a, port, token, app
    a.manager.stop_all(wait=30)
    httpd.shutdown()


def test_api_requires_token_host_and_json(server):
    a, port, token, _ = server
    assert _req(port, "/api/state")[0] == 403
    assert _req(port, "/api/state", token="wrong")[0] == 403
    assert _req(port, "/api/state", token=token, host="evil.example:80")[0] == 403
    assert _req(port, "/api/stop", token=token, body={}, ctype="text/plain")[0] == 415
    code, body, _ = _req(port, "/api/state", token=token)
    assert code == 200 and json.loads(body)["version"]
    code, body, headers = _req(port, "/")
    assert code == 200 and b"app.js" in body and "script-src 'self'" in headers["Content-Security-Policy"]
    assert _req(port, "/../server.py")[0] == 404
    assert _req(port, "/api/nope", token=token, body={})[0] == 404


def test_api_start_asks_before_using_the_windows_proxy(server):
    a, port, token, _ = server
    started = []
    a.manager.start = lambda spec: started.append(spec) or type("S", (), {"id": "x"})()
    code, body, _ = _req(port, "/api/start", token=token, body={"app_id": "everything"})
    r = json.loads(body)
    assert r["need_consent"] and "Windows proxy setting" in r["scope_text"] and not started
    r = json.loads(_req(port, "/api/start", token=token,
                        body={"app_id": "everything", "consent": True, "remember": True})[1])
    assert r["session"] == "x" and started[0]["hold"]
    assert json.loads(_req(port, "/api/start", token=token, body={"app_id": "everything"})[1])["session"]


def test_api_start_rejects_bad_paths(server):
    a, port, token, _ = server
    r = json.loads(_req(port, "/api/start", token=token, body={"path": "/no/such/program"})[1])
    assert "doesn't exist" in r["error"]


def test_api_full_session_through_the_server(server):
    a, port, token, app = server
    up = Upstream()
    exe = sys.executable
    r = json.loads(_req(port, "/api/start", token=token,
                        body={"path": exe, "args": f'"{app}" {up.port}'})[1])
    sid = r["session"]

    def state():
        st = json.loads(_req(port, "/api/state", token=token)[1])
        return next(s for s in st["sessions"] if s["id"] == sid), st

    wait_for(lambda: state()[0]["state"]["level"] == "connected")
    st = state()[1]
    assert any(t["kind"] == "custom" and t["path"] == os.path.abspath(exe) for t in st["apps"])
    _req(port, "/api/stop", token=token, body={"id": sid})
    wait_for(lambda: state()[0]["phase"] == "done", timeout=60)
    assert state()[0]["state"]["level"] == "stopped"
    assert any("Started" in x["text"] for x in state()[1]["activity"])


def test_api_restore_proxy(server):
    a, port, token, _ = server
    r = json.loads(_req(port, "/api/restore-proxy", token=token, body={})[1])
    assert r["result"] == "nothing"


def test_api_checks_job(server):
    a, port, token, _ = server
    _req(port, "/api/checks", token=token, body={})
    st = wait_for(lambda: (lambda s: s if s["jobs"]["checks"]["result"] else None)(
        json.loads(_req(port, "/api/state", token=token)[1])))
    ids = {c["id"] for c in st["jobs"]["checks"]["result"]}
    assert {"install", "service", "proxy", "tor"} <= ids
    assert next(c for c in st["jobs"]["checks"]["result"] if c["id"] == "service")["state"] == "ok"


def test_window_close_detection(tmp_path):
    a = App(str(tmp_path / "s"), str(tmp_path / "c.json"), str(tmp_path / "g.json"))
    a.last_poll = 100.0
    assert not a.window_closed(now=101)                # the page is still asking
    a.do_bye({})
    a.bye_at = 100.2
    assert a.window_closed(now=103)                    # goodbye, and no poll since
    a.last_poll = 101.0                                # a reload: asked again after the goodbye
    assert not a.window_closed(now=104)
    assert a.window_closed(now=192)                    # silent for 90 s: gone


def test_app_creates_a_missing_config(tmp_path):
    a = App(str(tmp_path / "s"), str(tmp_path / "new" / "config.json"), str(tmp_path / "g.json"))
    assert os.path.exists(tmp_path / "new" / "config.json")
    assert a.state()["version"]


def test_a_program_that_fails_is_not_remembered(server, tmp_path):
    a, port, token, _ = server
    bad = tmp_path / ("bad.exe" if IS_WINDOWS else "bad")
    bad.write_text("this is not a program")
    bad.chmod(0o755)
    sid = json.loads(_req(port, "/api/start", token=token, body={"path": str(bad)})[1])["session"]

    def state():
        return json.loads(_req(port, "/api/state", token=token)[1])
    s = wait_for(lambda: next((x for x in state()["sessions"] if x["id"] == sid and x["phase"] == "done"), None))
    assert s["state"]["level"] == "failed" and "couldn't be started" in s["state"]["detail"]
    assert not any(t.get("path") == str(bad) for t in state()["apps"])


def test_closing_the_app_with_sessions_does_not_need_windows(env):
    """Stopping everything ends in a proxy-setting cleanup that only exists on Windows."""
    tmp, app = env
    a = App(str(tmp / "s"), str(tmp / "c.json"), str(tmp / "g.json"), extra_flags=["--host-net"])
    up = Upstream()
    a.manager.start(_spec(app, up.port))
    wait_for(lambda: a.manager.running())
    a.shutdown(stop_sessions=True)                 # raised ModuleNotFoundError: winreg on Linux
    assert a.quit_event.is_set() and not a.manager.running()


# ---------------------------------------------------------------------------- tiles, restart, hints

def test_added_app_becomes_a_tile_and_starts_by_id(server, tmp_path):
    a, port, token, app = server
    prog = tmp_path / ("tool.exe" if IS_WINDOWS else "tool")
    prog.write_text("x")
    prog.chmod(0o755)
    r = json.loads(_req(port, "/api/add-app", token=token, body={"name": "My tool", "path": str(prog)})[1])
    st = json.loads(_req(port, "/api/state", token=token)[1])
    tile = next(t for t in st["apps"] if t["id"] == r["id"])
    assert tile["name"] == "My tool" and tile["kind"] == "custom" and tile["path"] == str(prog)
    started = []
    a.manager.start = lambda spec: started.append(spec) or type("S", (), {"id": "x"})()
    a.already_open = lambda key: None
    json.loads(_req(port, "/api/start", token=token, body={"app_id": r["id"]})[1])
    assert started[0]["name"] == "My tool" and started[0]["path"] == str(prog)
    _req(port, "/api/remove-recent", token=token, body={"id": r["id"]})
    st = json.loads(_req(port, "/api/state", token=token)[1])
    assert not any(t["id"] == r["id"] for t in st["apps"])
    assert st["all_apps"]["available"]               # a Windows-like app (fake registry)


def test_an_app_that_is_open_already_asks_to_restart(server, tmp_path):
    a, port, token, _ = server
    prog = tmp_path / ("steam.exe" if IS_WINDOWS else "steam")
    prog.write_text("x")
    prog.chmod(0o755)
    started = []
    a.manager.start = lambda spec: started.append(spec) or type("S", (), {"id": "x"})()
    a.already_open = lambda key: "Steam is already open." if key.startswith("steam") else None
    a.prefs.allow_system("steam.exe")
    a.prefs.allow_system("steam")
    r = json.loads(_req(port, "/api/start", token=token, body={"path": str(prog)})[1])
    assert r["need_restart"] and r["text"] == "Steam is already open." and not started
    r = json.loads(_req(port, "/api/start", token=token, body={"path": str(prog), "restart": True})[1])
    assert r["session"] and started[0]["restart"]


def test_hints_for_ubisoft_and_apps_around_bypass(server):
    a, port, token, _ = server
    a.relay_state = lambda: {"sites": [], "status": "off"}
    d = {"name": "All apps", "phase": "running", "failed_hosts": ["dmx.upc.ubisoft.com"],
         "around": ["Edge", "WindowsAzureGuestAgent", "Chrome"]}
    hints = a.hints(d)
    assert hints[0]["action"] == "relay_on"
    assert "Edge, Chrome were already open" in hints[1]["text"] and hints[1]["kind"] == "restart"
    a.relay_state = lambda: {"sites": ["dmx.upc.ubisoft.com"], "status": "ok"}
    assert len(a.hints(d)) == 1                       # the fix is on: no suggestion


def test_apps_around_bypass_leave_out_windows_itself(tmp_path):
    f = tmp_path / "connections.txt"
    f.write_text("10:00:00  msedge.exe (1)  1.2.3.4:443  ESTABLISHED  v4\n"
                 "10:00:00  svchost.exe (2)  1.2.3.4:443  ESTABLISHED  v4\n"
                 "10:00:00  pid 3 (3)  1.2.3.4:443  ESTABLISHED  v4\n"
                 "10:00:01  msedge.exe (1)  1.2.3.5:443  ESTABLISHED  v4\n"
                 "10:00:01  Discord.exe (9)  1.2.3.6:443  ESTABLISHED  v4\n")
    assert sessions.around_bypass(str(f)) == ["Edge", "Discord"]


def test_icon_png_encoding():
    from bypassd.gui import icons
    bgra = bytes([255, 0, 0, 255]) * 4                # 2x2 blue, opaque
    rows = icons.bgra_to_rgba_rows(bgra, 2, 2)
    assert rows[0] == bytes([0, 0, 255, 255]) * 2
    no_alpha = bytes([0, 0, 255, 0]) * 4               # old icon: alpha from the mask
    mask = bytes([255, 255, 255, 255]) + bytes(4) * 3   # first pixel transparent
    rows = icons.bgra_to_rgba_rows(no_alpha, 2, 2, mask)
    assert rows[0][3] == 0 and rows[0][7] == 255
    png = icons.png(rows, 2, 2)
    assert png.startswith(b"\x89PNG") and b"IEND" in png


def test_under_all_apps_a_windows_proxy_app_just_opens(server, tmp_path, monkeypatch):
    a, port, token, _ = server
    hold = type("H", (), {"spec": {"hold": True, "name": "All apps"}})()
    a.manager.running = lambda: [hold]
    a.already_open = lambda key: None
    opened = []
    monkeypatch.setattr("subprocess.Popen", lambda cmd, **kw: opened.append(cmd))
    monkeypatch.setattr(winlaunch, "resolve_cmd", lambda cmd: list(cmd))
    prog = tmp_path / ("steam.exe" if IS_WINDOWS else "steam")
    prog.write_text("x")
    prog.chmod(0o755)
    monkeypatch.setattr("bypassd.gui.catalog.describe", lambda name, path, force=False:
                        {"scope": "system", "scope_text": "uses the Windows proxy setting"})
    a.prefs.allow_system(catalog.app_key(str(prog)))
    try:
        r = json.loads(_req(port, "/api/start", token=token, body={"path": str(prog)})[1])
    finally:
        del a.manager.running                       # the real sessions again, for the teardown
    assert r["launched"] and opened == [[str(prog)]]


def test_a_connection_that_failed_after_routing_is_not_a_success():
    w = sessions.LogWatch(clock=Clock())
    w.feed("12:00:01 [bypassd] a.example:443 -> passthrough (no rule)\n"
           "12:00:02 [bypassd] a.example:443 unreachable (ConnectionResetError)\n")
    assert sum(w.counts.values()) == 0 and w.failed == 1
    level, label, _ = w.state("App", 5)
    assert level == "problem"                       # not "Connected"
    w.feed("12:00:03 [bypassd] b.example:443 -> passthrough (no rule)\n")
    assert w.state("App", 5)[0] == "connected"


def test_waiting_hint_only_for_app_only_sessions():
    w = sessions.LogWatch(clock=Clock())
    assert "Windows proxy setting" in w.state("App", 60)[2]
    assert "Windows proxy setting" not in w.state("your apps", 60, app_only=False)[2]


def test_window_gets_a_one_time_code_not_the_token(server):
    a, port, token, _ = server
    url = a.window_url()
    assert token not in url and "#n=" in url
    nonce = url.split("#n=")[1]
    code, body, _ = _req(port, "/api/hello", body={"nonce": nonce})
    assert code == 200 and json.loads(body)["token"] == token
    assert _req(port, "/api/hello", body={"nonce": nonce})[0] == 403      # used once only
    assert _req(port, "/api/hello", body={"nonce": "guess"})[0] == 403
    assert _req(port, "/api/hello", body={"nonce": a.window_url().split("#n=")[1]},
                host="evil.example:80")[0] == 403


def test_icons_only_for_tiles(server):
    a, port, token, _ = server
    for i in range(50):
        assert _req(port, f"/icon/c-{i:010d}.png")[0] == 404
    assert not getattr(a, "_icons", {})              # nothing cached for unknown ids


# ---------------------------------------------------------------------------- the main screen

def test_no_internet_is_said_plainly():
    clock = Clock()
    w = sessions.LogWatch(clock=clock)
    for h in ("a.com", "b.com"):
        w.feed(f"12:00:01 [bypassd] {h}:443 cannot resolve {h}\n")
    assert w.state("apps", 5)[0] == "checking"            # one or two dead names prove nothing
    w.feed("12:00:01 [bypassd] c.com:443 cannot resolve c.com\n")
    assert w.state("apps", 5)[0] == "offline"
    w.feed("12:00:02 [bypassd] d.com:443 -> passthrough (raced plain, 0.1s)\n")
    assert w.state("apps", 5)[0] == "connected"


def test_ubisoft_hint_when_the_network_forges_the_certificate(server):
    a, *_ = server
    w = sessions.LogWatch(clock=Clock())
    w.feed("12:00:01 [bypassd] dmx.upc.ubisoft.com:443 -> passthrough (own CA plain, 4.2s) [intercepted: head8, plain]\n")
    assert w.unverified_hosts() == ["dmx.upc.ubisoft.com"] and not w.failed_hosts()
    a.relay_state = lambda: {"sites": [], "status": "off"}
    hints = a.hints({"name": "All apps", "phase": "running", "unverified_hosts": w.unverified_hosts()})
    assert hints[0]["action"] == "relay_on"


def _hold(level="connected", label="Connected", phase="running", **kw):
    return {"id": "h", "hold": True, "phase": phase, "started": 1.0, "hints": [], "name": "All apps", "scope": "system",
            "state": {"level": level, "label": label, "detail": "why"}, **kw}


def test_power_states(server):
    a, *_ = server
    assert a.power([])["state"] == "off"
    assert a.power([_hold("busy", "Starting")])["state"] == "starting"
    assert a.power([_hold("busy", "Stopping")])["state"] == "stopping"
    on = a.power([_hold()])
    assert on["state"] == "on" and "should open" in on["text"]
    assert a.power([_hold("offline", "No internet connection")])["text"] == "why"
    failed = a.power([_hold("failed", "Couldn't start", phase="done")])
    assert failed["state"] == "off" and failed["error"] and failed["text"] == "why"
    steam = {**_hold(), "hold": False, "name": "Steam"}
    assert a.power([steam])["via"] == "Steam"


def test_power_switch_starts_and_stops_everything(server):
    a, port, token, _ = server
    started, stopped = [], []
    a.manager.start = lambda spec: started.append(spec) or type("S", (), {"id": "x"})()
    _req(port, "/api/power", token=token, body={"on": True})
    assert started[0]["hold"]
    assert "already off" in json.loads(_req(port, "/api/power", token=token, body={"on": False})[1])["error"]
    a.manager.running = lambda: [type("R", (), {"spec": {"hold": True}, "id": "x"})()]
    a.manager.stop = stopped.append
    try:
        _req(port, "/api/power", token=token, body={"on": False})
    finally:
        del a.manager.running
    assert stopped == ["x"]


def test_exclusions_through_the_api(server, tmp_path):
    a, port, token, _ = server
    post = lambda path, body: json.loads(_req(port, "/api/" + path, token=token, body=body)[1])   # noqa: E731
    assert post("exclude-site", {"site": "https://Portal.Example.edu/login"})["site"] == "portal.example.edu"
    post("exclude-site", {"site": "portal.example.edu"})                    # twice: listed once
    assert "error" in post("exclude-site", {"site": "nonsense"})
    prog = tmp_path / ("lab.exe" if IS_WINDOWS else "lab")
    prog.write_text("x")
    prog.chmod(0o755)
    exe = post("exclude-app", {"path": str(prog)})["exe"]
    ex = json.loads(_req(port, "/api/state", token=token)[1])["exclude"]
    assert ex["sites"] == ["portal.example.edu"] and [x["exe"] for x in ex["apps"]] == [exe]
    assert not any(p["path"] == str(prog) for p in post("programs", {})["programs"])
    a._network_domain = lambda: "lab.example.org"
    assert a.exclude()["suggest"] == "lab.example.org"
    post("exclude-site", {"site": "example.org"})
    assert a.exclude()["suggest"] is None                                   # already covered
    post("unexclude", {"exe": exe})
    post("unexclude", {"site": "portal.example.edu"})
    cfg = json.load(open(a.cfg_path))
    assert cfg["exclude"] == {"sites": ["example.org"], "apps": []} and cfg["rules"]


def test_closing_the_window_with_an_icon_leaves_bypass_on(tmp_path):
    a = App(str(tmp_path / "s"), str(tmp_path / "c.json"), str(tmp_path / "g.json"))
    ended = type("W", (), {"poll": lambda self: 0})()
    said = []
    a.tray = type("T", (), {"balloon": lambda self, *t: said.append(t), "stop": lambda self: None})()
    a.window_closed = lambda now=None: True
    a.window = ended
    a.manager.running = lambda: ["something"]
    a._watch_window(ended)
    assert not a.quit_event.is_set() and a.window is None and "still on" in said[0][0]
    a.window, a.manager.running = ended, lambda: []
    a._watch_window(ended)
    assert a.quit_event.is_set()                                            # nothing on: it ends


def test_tray_menu_offers_the_opposite(tmp_path):
    a = App(str(tmp_path / "s"), str(tmp_path / "c.json"), str(tmp_path / "g.json"))
    assert a.tray_menu()[1][0] == "Turn on"
    a.manager.running = lambda: [type("R", (), {"spec": {"hold": True}})()]
    assert a.tray_menu()[1][0] == "Turn off"


def test_page_uses_no_inline_styles_or_scripts():
    """The security policy blocks them silently: a style that is there but never applies."""
    base = os.path.join(ROOT, "bypassd", "gui", "static")
    js, html = open(os.path.join(base, "app.js")).read(), open(os.path.join(base, "index.html")).read()
    assert "style:" not in js and "style=" not in html and "<script>" not in html
