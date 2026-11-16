"""Tests for the user-facing `bypass` front end. No network, no namespaces."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from bypassd import cli  # noqa: E402


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("BYPASSD_CONFIG", str(tmp_path / "config.json"))
    monkeypatch.setenv("BYPASSD_STATE", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "share"))
    return tmp_path


def cfg(env):
    return json.loads((env / "config.json").read_text())


def test_first_use_creates_config_with_default_apps(env, capsys):
    assert cli.main(["apps"]) == 0
    c = cfg(env)
    assert "sober" in c["apps"] and c["apps"]["sober"]["tor"] is False
    assert "sober" in capsys.readouterr().out


def test_block_normalizes_and_unblock_removes(env, capsys):
    cli.main(["block", "https://Example.ORG/some/path"])
    assert {"suffix": "example.org", "mode": "auto"} in cfg(env)["rules"]
    cli.main(["block", "example.org", "--tunnel"])
    rules = [r for r in cfg(env)["rules"] if r["suffix"] == "example.org"]
    assert rules == [{"suffix": "example.org", "mode": "tunnel"}]
    cli.main(["unblock", "example.org"])
    assert all(r["suffix"] != "example.org" for r in cfg(env)["rules"])


def test_block_rejects_non_domain(env):
    with pytest.raises(SystemExit):
        cli.main(["block", "not a domain"])


def test_add_app_desktop_and_remove(env, capsys):
    cli.main(["add-app", "mytool", "--tor", "--", "curl", "https://x.test"])
    assert cfg(env)["apps"]["mytool"] == {"description": "curl https://x.test",
                                          "cmd": ["curl", "https://x.test"], "tor": True, "rules": []}
    cli.main(["desktop", "mytool"])
    desk = env / "share" / "applications" / "bypass-mytool.desktop"
    assert "Exec=" in desk.read_text() and desk.read_text().rstrip().endswith("Categories=Game;")
    cli.main(["remove-app", "mytool"])
    assert "mytool" not in cfg(env)["apps"] and not desk.exists()


def test_add_app_refuses_subcommand_name(env):
    with pytest.raises(SystemExit):
        cli.main(["add-app", "hosts", "--", "true"])


def test_app_rules_override_global_and_tor_sets_exit():
    base = {"rules": [{"suffix": "roblox.com", "mode": "auto"}, {"suffix": "steam.test", "mode": "auto"}]}
    app = {"rules": [{"suffix": "roblox.com", "mode": "tunnel"}]}
    eff = cli.effective_config(base, app, tor=True)
    assert eff["rules"][0] == {"suffix": "roblox.com", "mode": "tunnel"}
    assert sum(r["suffix"] == "roblox.com" for r in eff["rules"]) == 1
    assert eff["tunnel_socks5"] == f"127.0.0.1:{cli.TOR_PORT}"
    assert base["rules"][0]["mode"] == "auto"   # input not mutated


def test_ca_renewed_when_new_domain_added(env, capsys):
    sd = str(env / "state")
    c1 = {"rules": [{"suffix": "a.test", "mode": "auto"}]}
    crt, _, _ = cli.ensure_ca(c1, sd)
    first = open(crt).read()
    cli.ensure_ca(c1, sd)                       # same domains: kept
    assert open(crt).read() == first
    c2 = {"rules": c1["rules"] + [{"suffix": "b.test", "mode": "auto"}]}
    cli.ensure_ca(c2, sd)                       # new domain: renewed, constrained to both
    assert open(crt).read() != first
    out = subprocess.run(["openssl", "x509", "-in", crt, "-noout", "-ext", "nameConstraints"],
                         capture_output=True, text=True).stdout
    assert "a.test" in out and "b.test" in out
    assert "renewed" in capsys.readouterr().err


def test_unknown_command_is_a_clear_error(env, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["definitely-not-a-program-xyz"])
    assert "not a bypass command" in str(e.value)


def test_help_with_no_args(env, capsys):
    assert cli.main([]) == 0
    assert "bypass sober" in capsys.readouterr().out


def test_summary_counts_and_hints(tmp_path, capsys):
    log = tmp_path / "log"
    log.write_text("[bypassd] a.test:443 -> decoy via 1.2.3.4 sni=x (r)\n"
                   "[bypassd] b.test:443 -> tunnel (rule)\n"
                   "[bypassd] c.test:443 -> unreachable (no tunnel)\n"
                   "[bypassd] d.test:443 -> passthrough (no rule)\n")
    cli.summarize(str(log), 0)
    err = capsys.readouterr().err
    assert "1 via decoy" in err and "1 via tunnel" in err and "unreachable" not in err.split("could")[0]
    assert "could not reach: c.test" in err and "--tor" in err


# ---------------------------------------------------------------- Linux edge cases

def test_install_hint_follows_distro(monkeypatch):
    for fam, want in (("arch", "sudo pacman -S passt"), ("debian", "sudo apt install passt"),
                      ("fedora", "sudo dnf install passt"), ("suse", "sudo zypper install passt")):
        monkeypatch.setattr(cli, "distro_family", lambda f=fam: f)
        assert cli.install_hint("passt") == want
    monkeypatch.setattr(cli, "distro_family", lambda: "debian")
    assert cli.install_hint("nss") == "sudo apt install libnss3-tools"


def test_refuses_root(monkeypatch):
    monkeypatch.setattr(cli.shutil, "which", lambda t: "/usr/bin/" + t)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.delenv("BYPASSD_ALLOW_ROOT", raising=False)
    with pytest.raises(SystemExit, match="sudo"):
        cli.require_tools()


@pytest.mark.parametrize("files,expect", [
    ({"/proc/sys/kernel/apparmor_restrict_unprivileged_userns": "1"}, "apparmor_restrict_unprivileged_userns=0"),
    ({"/proc/sys/kernel/unprivileged_userns_clone": "0"}, "unprivileged_userns_clone=1"),
    ({"/proc/sys/user/max_user_namespaces": "0"}, "max_user_namespaces"),
    ({"/proc/self/status": "Name:\tx\nNoNewPrivs:\t1\n"}, "normal terminal"),
])
def test_userns_hint(monkeypatch, files, expect):
    monkeypatch.setattr(cli, "_read", lambda p: files.get(p))
    assert expect in cli.userns_hint()


def test_snap_programs_are_refused(monkeypatch, tmp_path):
    cfg = tmp_path / "c.json"
    cfg.write_text('{"rules": []}')
    monkeypatch.setattr(cli.shutil, "which", lambda t: "/snap/bin/firefox" if t == "firefox" else None)
    monkeypatch.setattr(cli.os.path, "realpath", lambda p: "/usr/bin/snap" if p == "/snap/bin/firefox" else p)
    monkeypatch.setattr(cli, "IS_WINDOWS", False)
    with pytest.raises(SystemExit, match="Snap"):
        cli.friendly_run(["firefox"], str(cfg))
