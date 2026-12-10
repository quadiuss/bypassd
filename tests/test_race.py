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


def test_own_ca_site_is_passed_through(monkeypatch):
    # Windows Update / Microsoft CDN: their own root, so the certificate fails the public roots
    # by EVERY method, splits included (a split hides the name: not the network's doing).
    fake_network(monkeypatch, answers={"plain": True, "head8": True, "tcp1": True},
                 verdicts={"plain": "intercepted", "head8": "intercepted", "tcp1": "intercepted"},
                 delays={"head8": 0.05})
    r = racemod.race("1.2.3.4", 443, "tas02.sls.update.microsoft.com", b"\x16hello",
                     plan=(("plain", 0.0), ("head8", 0.0), ("tcp1", 0.1)), timeout=2)
    assert r.unverified and r.strategy == "plain" and r.first == TLS_ANSWER
    assert not racemod.race("1.2.3.4", 443, "x", b"\x16hello", allow_own_ca=False,
                            plan=(("plain", 0.0), ("head8", 0.0)), timeout=2)


def test_a_stronger_split_that_passes_beats_the_own_ca_rule(monkeypatch):
    # The network reassembles head8 and forges the certificate; bytewise gets the real one.
    fake_network(monkeypatch, answers={"plain": True, "head8": True, "bytewise": True},
                 verdicts={"plain": "intercepted", "head8": "intercepted", "bytewise": True},
                 delays={"bytewise": 0.3})
    r = racemod.race("1.2.3.4", 443, "blocked.example", b"\x16hello",
                     plan=(("plain", 0.0), ("head8", 0.0), ("bytewise", 0.2)), timeout=2)
    assert r.strategy == "bytewise" and not r.unverified


def test_interception_that_a_split_avoids_is_not_passed_through(monkeypatch):
    fake_network(monkeypatch, answers={"plain": True, "head8": False},
                 verdicts={"plain": "intercepted", "head8": False})
    r = racemod.race("1.2.3.4", 443, "dmx.example", b"\x16hello",
                     plan=(("plain", 0.0), ("head8", 0.0)), timeout=1)
    assert r is None                               # no proof it is the site's own CA


# ---------------------------------------------------------------- HelloRetryRequest (real TLS)

@pytest.fixture
def hrr_server(tmp_path):
    """A TLS 1.3 server that only accepts P-256: a client that guessed X25519 first gets a
    HelloRetryRequest (seen with Microsoft and Akamai servers) and must send a second hello."""
    import ssl
    from bypassd import x509lite
    ca, cak = x509lite.make_ca("test CA", ["test.example"])
    crt, key = x509lite.make_leaf("hrr.test.example", ca, cak)
    (tmp_path / "ca.pem").write_text(ca)
    (tmp_path / "leaf.pem").write_text(crt + key)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(str(tmp_path / "leaf.pem"))
    sctx.minimum_version = ssl.TLSVersion.TLSv1_3
    sctx.set_ecdh_curve("prime256v1")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)

    def one(c):
        try:
            t = sctx.wrap_socket(c, server_side=True)
            t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            t.close()
        except OSError:
            c.close()

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    yield srv.getsockname()[1], ssl.create_default_context(cafile=str(tmp_path / "ca.pem"))
    srv.close()


def test_certificate_check_completes_after_hello_retry(hrr_server, monkeypatch):
    import ssl
    from bypassd import probe
    port, cctx = hrr_server
    # The server really asks for a retry.
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    o = cctx.wrap_bio(inc, out, server_hostname="hrr.test.example")
    try:
        o.do_handshake()
    except ssl.SSLWantReadError:
        pass
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall(out.read())
        assert probe.is_hello_retry(s.recv(65536))
    monkeypatch.setattr(probe, "_VERIFY_CTX", cctx)
    for st in ("plain", "head8", "tcp1"):
        assert probe.verified_tls("127.0.0.1", "hrr.test.example", st, timeout=3, port=port) is True, st


def test_second_hello_is_split_too(monkeypatch):
    from bypassd import probe
    split_calls = []
    monkeypatch.setattr(probe, "send_split", lambda s, rec, host, st: (split_calls.append(rec), s.sendall(rec)))
    ccs = b"\x14\x03\x03\x00\x01\x01"
    hello = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00"
    app, app_peer = socket.socketpair()
    up, up_peer = socket.socketpair()
    app_peer.sendall(ccs + hello[:7])                # arrives in pieces
    threading.Timer(0.1, lambda: app_peer.sendall(hello[7:] + b"\x17rest")).start()
    assert probe.resend_split_hello(app, up, "x.example", "head8") is True
    assert split_calls == [hello]
    up.settimeout(1)
    got = b""
    while len(got) < len(ccs + hello + b"\x17rest"):
        got += up_peer.recv(100)
    assert got == ccs + hello + b"\x17rest"


def test_send_flight_splits_only_a_client_hello(monkeypatch):
    from bypassd import probe
    calls = []
    monkeypatch.setattr(probe, "send_split", lambda s, rec, host, st: calls.append(rec))
    a, b = socket.socketpair()
    finished = b"\x17\x03\x03\x00\x02ab"
    probe.send_flight(a, finished, "x", "head8")
    assert calls == [] and b.recv(100) == finished
    hello = b"\x16\x03\x03\x00\x02\x01\x00"
    probe.send_flight(a, b"\x14\x03\x03\x00\x01\x01" + hello, "x", "head8")
    assert calls == [hello]


def test_a_split_win_rechecks_direct_and_switches_back(tmp_path, monkeypatch):
    from bypassd import proxy as proxymod
    from bypassd.policy import DEFAULTS
    p = proxymod.Proxy(dict(DEFAULTS), str(tmp_path))
    learned = []
    monkeypatch.setattr(p.policy, "learn", lambda *a, **k: learned.append(a))
    p._recheck_direct("example.com", 443, "1.2.3.4", verify=lambda *a, **k: True)
    for _ in range(50):
        if learned:
            break
        time.sleep(0.02)
    assert learned and learned[0][2] == "plain"
    learned.clear()
    p._recheck_direct("example.com", 443, "1.2.3.4", verify=lambda *a, **k: True)
    time.sleep(0.1)
    assert learned == []                          # at most once an hour per site
    p._recheck_direct("blocked.example", 443, "1.2.3.4", verify=lambda *a, **k: False)
    time.sleep(0.1)
    assert learned == []                          # direct really blocked: keep the split


def test_race_reports_what_failed(monkeypatch):
    fake_network(monkeypatch, answers={"plain": False, "head8": True},
                 verdicts={"plain": False, "head8": True})
    r = racemod.race("1.2.3.4", 443, "blocked.example", b"\x16hello",
                     plan=(("plain", 0.0), ("head8", 0.05)), timeout=2)
    assert r.strategy == "head8" and "plain" in r.failed


def test_own_ca_is_remembered_in_memory_only(tmp_path, monkeypatch):
    from bypassd import proxy as proxymod
    from bypassd.policy import DEFAULTS
    p = proxymod.Proxy(dict(DEFAULTS), str(tmp_path))
    plans, learned = [], []
    monkeypatch.setattr(p.policy, "learn", lambda *a, **k: learned.append(a))

    def fake_race(ip, port, host, hello, plan=None, **kw):
        plans.append(list(plan))
        a, b = socket.socketpair()
        b.shutdown(socket.SHUT_WR)                   # the "server" ends at once: no splice work
        threading.Timer(0.5, b.close).start()
        return racemod.RaceResult("plain", a, TLS_ANSWER, 0.1, ["plain", "head8"],
                                  unverified=len(plans) == 1, failed={"plain", "head8"})
    monkeypatch.setattr(proxymod, "race", fake_race)
    for _ in range(2):
        c, peer = socket.socketpair()
        peer.shutdown(socket.SHUT_WR)                # the "app" has sent everything
        p.raced(c, "1.2.3.4", 443, b"\x16hello", "r.msftstatic.com")
        c.close()
        peer.close()
    assert plans[1] == [("plain", 0.0, False)]        # second connection: no race, no check
    assert learned == []                             # never written to the verdicts file
