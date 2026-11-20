"""Hop report (Roblox game connections per run) and pasta's log arguments."""
import os

from bypassd import cli

JOIN = "2026-11-20T{t}Z,1.0,a,6 [FLog::Output] ! Joining game 'x' place 1 at 10.0.0.1\n"
CONN = "2026-11-20T{t}Z,1.0,a,6,Info [DFLog::RbxTransportDummyClient] Connected to server at {ip}:50526\n"
ACC = "2026-11-20T{t}Z,1.0,a,6,Info [DFLog::NetworkClient] Connection accepted from {ip}|{p}\n"
TP = "2026-11-20T{t}Z,1.0,a,6 [FLog::SessionTransitionFSM] Teleported.\n"
ACK = "2026-11-20T{t}Z,1.0,a,6,Warning [DFLog::RakNet] AckTimeout: Last Packet received time: 20003 ms\n"

OK = (JOIN.format(t="14:41:28.306") + CONN.format(t="14:41:28.465", ip="128.116.47.33")
      + ACC.format(t="14:41:28.586", ip="128.116.47.33", p=52986)
      + TP.format(t="14:46:46.309") + JOIN.format(t="14:46:46.323")
      + ACC.format(t="14:46:47.512", ip="128.116.54.33", p=62160))
# Hop to B, then B dies; the user rejoins C.
LOST = (OK + TP.format(t="14:50:00.000") + JOIN.format(t="14:50:00.010")
        + CONN.format(t="14:50:00.300", ip="128.116.47.40")
        + ACC.format(t="14:50:00.400", ip="128.116.47.40", p=58774)
        + ACK.format(t="14:50:20.400")
        + JOIN.format(t="14:51:00.000") + ACC.format(t="14:51:00.500", ip="128.116.31.33", p=60868))
# Hop whose link dies before "Connection accepted": must be pinned on the new server.
EARLY = (OK + TP.format(t="14:50:00.000") + JOIN.format(t="14:50:00.010")
         + CONN.format(t="14:50:00.300", ip="128.116.47.40") + ACK.format(t="14:50:20.300"))


def _run(tmp_path, app_log, pasta=None):
    (tmp_path / "app-2.745_20261120T144050Z_Player_last.log").write_text(app_log)
    if pasta is not None:
        (tmp_path / "pasta.log").write_text(pasta)
    return cli.hop_report(str(tmp_path))


def test_no_app_log_says_nothing(tmp_path):
    assert cli.hop_report(str(tmp_path)) == []


def test_all_hops_held(tmp_path):
    out = _run(tmp_path, OK)
    assert out == ["Roblox: joined 2 game server(s), 1 server hop(s); every connection held."]
    assert (tmp_path / "hops.txt").read_text().startswith("Roblox: joined 2")


def test_lost_hop_counts_and_pins(tmp_path):
    out = _run(tmp_path, LOST, "")
    assert out[0] == "Roblox: joined 4 game server(s), 2 server hop(s); 1 connection(s) lost."
    assert "128.116.47.40|58774 at 14:50:00 UTC, connection lost at 14:50:20 UTC" in out[1]
    assert "--debug-net" in out[2]


def test_loss_before_accepted_is_pinned_on_new_server(tmp_path):
    out = _run(tmp_path, EARLY, "")
    assert "128.116.47.40:50526 at 14:50:00 UTC" in out[1]


def test_pasta_drop_for_this_server(tmp_path):
    pasta = ("1.0: Flow 7 (INI): TAP [10.217.45.67]:40422 -> [128.116.47.40]:58774 => ?\n"
             "1.1: Flow 7 (UDP flow): Couldn't connect flow socket\n")
    out = _run(tmp_path, LOST, pasta)
    assert "pasta dropped this server's packets (1 times" in out[2]


def test_pasta_drop_for_other_flow_is_not_blamed(tmp_path):
    pasta = ("1.0: Flow 2 (NEW): FREE -> NEW\n"
             "1.0: Flow 2 (INI): TAP [10.217.45.67]:5353 -> [10.217.44.1]:53 => ?\n"
             "1.1: Flow 2 (UDP flow): Couldn't connect flow socket\n"
             "9.0: WARNING: Dropping datagram with no flow TAP 10.217.45.67:1 -> 1.1.1.1:53\n")
    out = _run(tmp_path, LOST, pasta)
    assert "pasta logged no problem with this server" in out[2]


def test_non_debug_warning_log_does_not_claim_upstream(tmp_path):
    out = _run(tmp_path, LOST, "3.0: Flow 3 (UDP flow): Couldn't connect flow socket\n")
    assert "--debug-net" in out[2]


def test_host_net_run_has_no_pasta_verdict(tmp_path):
    out = _run(tmp_path, LOST)
    assert len(out) == 2


def test_keep_app_logs_skips_other_sessions(tmp_path, monkeypatch):
    import calendar
    import time
    logs = tmp_path / "logs"
    logs.mkdir()
    old = logs / "2.745_20261120T100000Z_Player_a_last.log"
    new = logs / "2.745_20261120T144050Z_Player_b_last.log"
    old.write_text("x")
    new.write_text("y")
    since = calendar.timegm(time.strptime("20261120T144045", "%Y%m%dT%H%M%S"))
    for f in (old, new):
        os.utime(f, (since + 60, since + 60))
    monkeypatch.setitem(cli.APP_LOGS, "org.vinegarhq.Sober", str(logs / "*.log"))
    run = tmp_path / "run"
    run.mkdir()
    cli.keep_app_logs(["flatpak", "run", "org.vinegarhq.Sober"], str(run), since)
    assert sorted(os.listdir(run)) == ["app-" + new.name]


def test_pasta_log_args(tmp_path):
    lp = str(tmp_path / "proxy.log")
    quiet = cli.pasta_log_args(lp)
    assert quiet[0] == "--quiet" and os.path.join(str(tmp_path), "pasta.log") in quiet
    dbg = cli.pasta_log_args(lp, debug_net=True)
    assert "-d" in dbg and "--quiet" not in dbg and "none" not in dbg
    assert cli.pasta_log_args(None) == ["--quiet"]
