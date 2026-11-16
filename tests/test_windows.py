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
        data["pid"] = holder.pid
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
