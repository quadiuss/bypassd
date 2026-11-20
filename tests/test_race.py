"""The race: parallel methods, certificate check, per-network memory. No network needed."""
import os
import socket
import sys
import threading
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from bypassd import netid, race as racemod  # noqa: E402
from bypassd.policy import Policy  # noqa: E402
from bypassd.proxy import is_sinkhole  # noqa: E402

TLS_ANSWER = b"\x16\x03\x03\x00\x02\x02\x00"


def fake_network(monkeypatch, answers, verdicts, delays=None):
    """answers: strategy -> True (server answers the app's hello) / False (reset).
    verdicts: strategy -> True / "intercepted" / False for the certificate check."""
    opened = []

    def split_socket(ip, port, strategy, timeout):
        a, b = socket.socketpair()
        opened.append((strategy, a))

        def server():
            try:
                b.recv(65536)
                time.sleep((delays or {}).get(strategy, 0))
                if answers.get(strategy):
                    b.sendall(TLS_ANSWER)
                else:
                    b.close()
            except OSError:
                pass
        threading.Thread(target=server, daemon=True).start()
        return a

    def verified_tls(ip, host, strategy, timeout=6, port=443):
        time.sleep((delays or {}).get(strategy, 0))
        return verdicts.get(strategy, False)

    monkeypatch.setattr(racemod, "split_socket", split_socket)
    monkeypatch.setattr(racemod, "send_split", lambda s, h, host, st: s.sendall(h))
    monkeypatch.setattr(racemod, "verified_tls", verified_tls)
    return opened


def test_intercepted_method_never_wins(monkeypatch):
    # Direct answers fastest, but with the network's own certificate (like krunker.io on campus).
    opened = fake_network(monkeypatch,
                          answers={"plain": True, "head8": True},
                          verdicts={"plain": "intercepted", "head8": True},
                          delays={"head8": 0.05})
    r = racemod.race("1.2.3.4", 443, "krunker.io", b"\x16hello", timeout=2)
    assert r.strategy == "head8"
    assert r.first == TLS_ANSWER
    assert r.verify_failed == ["plain"]
    # every losing app connection is closed, the winner is kept open
    for strategy, s in opened:
        assert (s.fileno() == -1) == (s is not r.sock)
    r.sock.close()


def test_no_method_returns_none(monkeypatch):
    fake_network(monkeypatch, answers={}, verdicts={})
    t = time.monotonic()
    assert racemod.race("1.2.3.4", 443, "dmx.example", b"\x16h", timeout=2) is None
    assert time.monotonic() - t < 3


def test_known_method_skips_verification(monkeypatch):
    fake_network(monkeypatch, answers={"tls1": True}, verdicts={})      # tls1 would fail a check
    r = racemod.race("1.2.3.4", 443, "a.example", b"\x16h", plan=[("tls1", 0.0, False)], timeout=2)
    assert r.strategy == "tls1"
    r.sock.close()


def test_verify_only_race_for_prewarming(monkeypatch):
    fake_network(monkeypatch, answers={}, verdicts={"head8": True, "bytewise": True},
                 delays={"bytewise": 0.2})
    r = racemod.race("1.2.3.4", 443, "a.example", None, timeout=2)
    assert r.strategy == "head8" and r.sock is None


def test_not_a_tls_answer_does_not_win(monkeypatch):
    fake_network(monkeypatch, answers={"plain": True}, verdicts={"plain": True})
    monkeypatch.setattr(racemod, "_looks_like_tls_answer", lambda d: False)   # e.g. a block page
    assert racemod.race("1.2.3.4", 443, "a.example", b"\x16h", timeout=1) is None


def test_policy_remembers_per_network_and_forgets_after_two_failures(tmp_path, monkeypatch):
    cfg = {"decoy_names": [], "rules": [], "probe_path": "/", "verdict_ttl": 600}
    p = Policy(cfg, str(tmp_path / "v.json"))
    monkeypatch.setattr(netid, "current", lambda: "campus")
    p.learn("apis.roblox.com", 443, "head8", "1.1.1.1", 0.3)
    assert p.known("apis.roblox.com")["via"] == "head8"
    monkeypatch.setattr(netid, "current", lambda: "home")
    assert p.known("apis.roblox.com") is None                       # not learned on this network
    assert p.known_hosts_elsewhere() == ["apis.roblox.com"]         # worth pre-warming here
    monkeypatch.setattr(netid, "current", lambda: "campus")
    assert p.failed("apis.roblox.com") is False                     # one reset: keep it
    assert p.known("apis.roblox.com")
    assert p.failed("apis.roblox.com") is True                      # two in a row: race again
    assert p.known("apis.roblox.com") is None


@pytest.mark.parametrize("ip,sink", [("0.0.0.0", True), ("::", True), ("0.1.2.3", True),
                                     ("127.0.0.1", False), ("::1", False), ("1.1.1.1", False)])
def test_sinkhole(ip, sink):
    assert is_sinkhole(ip) is sink


def test_netid_is_short_and_stable():
    a, b = netid.current(), netid.current()
    assert a == b and len(a) == 8


def test_sibling_hint_uses_same_domain_or_ip(tmp_path, monkeypatch):
    cfg = {"decoy_names": [], "rules": [], "probe_path": "/", "verdict_ttl": 600}
    p = Policy(cfg, str(tmp_path / "v.json"))
    monkeypatch.setattr(netid, "current", lambda: "campus")
    p.learn("apis.roblox.com", 443, "head8", "128.116.97.3")
    p.learn("games.roblox.com", 443, "head8", "128.116.97.3")
    p.learn("store.steampowered.com", 443, "tls1", "23.1.1.1")
    assert p.sibling_hint("friends.roblox.com") == "head8"           # same domain
    assert p.sibling_hint("other.example", ip="23.1.1.1") == "tls1"  # same IP
    assert p.sibling_hint("unrelated.example") is None
    monkeypatch.setattr(netid, "current", lambda: "home")
    assert p.sibling_hint("friends.roblox.com") is None              # other network: no hint
