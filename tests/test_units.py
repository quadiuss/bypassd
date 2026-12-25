"""Unit tests for bypassd. No network, no root, no namespaces."""
import os
import socket
import ssl
import subprocess
import ssl
import struct
import sys
import tempfile
import threading
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from bypassd import sni, socks5  # noqa: E402
from bypassd.ca import LeafIssuer, init_ca  # noqa: E402
from bypassd.policy import Policy  # noqa: E402
from bypassd.probe import http_ok  # noqa: E402


def client_hello(server_name):
    """Real ClientHello bytes produced by Python's TLS stack, no network needed."""
    ctx = ssl.create_default_context()
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_side=False, server_hostname=server_name)
    with pytest.raises(ssl.SSLWantReadError):
        obj.do_handshake()
    return out.read()


@pytest.mark.parametrize("name", ["store.steampowered.com", "clientsettingscdn.roblox.com",
                                  "a.b.c.example.org", "x.test"])
def test_sni_roundtrip(name):
    assert sni.parse_sni(client_hello(name)) == name


def test_sni_non_tls_and_garbage():
    assert sni.parse_sni(b"GET / HTTP/1.1\r\n\r\n") is None
    assert sni.parse_sni(b"") is None
    assert sni.parse_sni(b"\x16\x03\x01\x00\x02\x01\x00") is None


def test_read_client_hello_reads_full_record():
    hello = client_hello("full.example.com")
    a, b = socket.socketpair()
    try:
        a.sendall(hello)
        got = sni.read_client_hello(b)
        assert got == hello
        assert sni.parse_sni(got) == "full.example.com"
    finally:
        a.close()
        b.close()


def test_socks5_connect_relays_bytes():
    # local echo target
    echo = socket.socket(); echo.bind(("127.0.0.1", 0)); echo.listen(1)
    echo_port = echo.getsockname()[1]

    def echo_loop():
        c, _ = echo.accept()
        c.sendall(c.recv(100))
        c.close()
    threading.Thread(target=echo_loop, daemon=True).start()

    # minimal SOCKS5 server: no-auth, CONNECT, domain name -> 127.0.0.1
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    srv_port = srv.getsockname()[1]
    seen = {}
    # simpler, correct relay: forward client bytes to echo and back
    def socks_relay():
        c, _ = srv.accept()
        c.recv(3); c.sendall(b"\x05\x00")
        c.recv(4)
        n = c.recv(1)[0]
        seen["host"] = c.recv(n).decode()
        seen["port"] = int.from_bytes(c.recv(2), "big")
        c.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
        up = socket.create_connection(("127.0.0.1", echo_port))
        up.sendall(c.recv(100))
        c.sendall(up.recv(100))
        up.close(); c.close()
    threading.Thread(target=socks_relay, daemon=True).start()

    s = socks5.connect("127.0.0.1", srv_port, "target.example", 443)
    s.sendall(b"ping")
    assert s.recv(100) == b"ping"
    s.close()
    assert seen == {"host": "target.example", "port": 443}


def test_socks5_refused_raises():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]

    def refuse():
        c, _ = srv.accept()
        c.recv(3); c.sendall(b"\x05\x00")
        c.recv(4); n = c.recv(1)[0]; c.recv(n + 2)
        c.sendall(b"\x05\x05\x00\x01" + b"\x00" * 6)  # rep=5 connection refused
        c.close()
    threading.Thread(target=refuse, daemon=True).start()
    with pytest.raises(socks5.SocksError):
        socks5.connect("127.0.0.1", port, "nope.example", 443)


def make_policy(cfg, probe_results, addresses=lambda h, ip: [ip], socks_ok=frozenset()):
    """probe_results: set of (ip, sni) pairs that succeed. socks_ok: tunnel tiers that work."""
    calls = []

    def probe(ip, port, sni, host, path):
        calls.append((ip, sni))
        return (ip, sni) in probe_results

    def socks_probe(socks, host, path):
        return any(name in socks_ok for name in ("desync", "tor") if socks == cfg_endpoint.get(name))
    cfg_endpoint = {"desync": cfg.get("desync_socks5"), "tor": cfg.get("tunnel_socks5")}

    def split_probe(ip, host, path, strategy):
        # only the direct, verified connection is modelled here; split strategies do not help
        return strategy == "plain" and (ip, host) in probe_results
    d = tempfile.mkdtemp()
    base = {"decoy_names": ["decoy.one", "decoy.two"], "tunnel_socks5": None,
            "probe_path": "/", "verdict_ttl": 600, "rules": [{"suffix": "blocked.test", "mode": "auto"}]}
    base.update(cfg)
    return Policy(base, os.path.join(d, "v.json"), probe=probe, addresses=addresses,
                  socks_probe=socks_probe, split_probe=split_probe), calls


def test_policy_unmatched_host_is_passthrough():
    p, calls = make_policy({}, set())
    d = p.decide("unrelated.example", "1.2.3.4")
    assert d.mode == "passthrough" and calls == []


def test_policy_auto_real_sni_works():
    p, _ = make_policy({}, {("1.2.3.4", "www.blocked.test")})
    assert p.decide("www.blocked.test", "1.2.3.4").mode == "passthrough"


def test_policy_auto_decoy_when_real_fails():
    p, _ = make_policy({}, {("1.2.3.4", "decoy.two")})
    d = p.decide("www.blocked.test", "1.2.3.4")
    assert (d.mode, d.ip, d.decoy) == ("decoy", "1.2.3.4", "decoy.two")


def test_policy_tries_other_addresses_for_decoy():
    p, _ = make_policy({}, {("9.9.9.9", "decoy.one")},
                       addresses=lambda h, ip: [ip, "9.9.9.9"])
    d = p.decide("www.blocked.test", "1.2.3.4")
    assert (d.mode, d.ip, d.decoy) == ("decoy", "9.9.9.9", "decoy.one")


def test_policy_unreachable_without_tunnel():
    p, _ = make_policy({}, set())
    d = p.decide("www.blocked.test", "1.2.3.4")
    assert d.mode == "unreachable" and "no tunnel" in d.reason


def test_policy_falls_back_to_tunnel():
    p, _ = make_policy({"tunnel_socks5": "127.0.0.1:1080"}, set(), socks_ok={"tor"})
    d = p.decide("www.blocked.test", "1.2.3.4")
    assert d.mode == "tunnel" and d.via == "tor"


def test_policy_verdict_is_cached():
    p, calls = make_policy({}, {("1.2.3.4", "decoy.one")})
    p.decide("www.blocked.test", "1.2.3.4")
    n = len(calls)
    p.decide("www.blocked.test", "1.2.3.4")
    assert len(calls) == n


def test_explicit_decoy_rule_without_working_candidate_is_unreachable():
    p, _ = make_policy({"rules": [{"suffix": "blocked.test", "mode": "decoy"}]}, set())
    assert p.decide("www.blocked.test", "1.2.3.4").mode == "unreachable"


@pytest.fixture
def local_tls_server():
    """TLS server presenting a cert for 'site.test' issued by our local CA; serves HTTP status."""
    d = tempfile.mkdtemp()
    crt, key = init_ca(os.path.join(d, "ca"), ["test"])
    leaf_crt, leaf_key = LeafIssuer(crt, key, os.path.join(d, "leaves")).leaf("site.test")
    servers = {}

    def make(status):
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(leaf_crt, leaf_key)
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(8)

        def loop():
            while True:
                try:
                    raw, _ = srv.accept()
                except OSError:
                    return
                try:
                    c = sctx.wrap_socket(raw, server_side=True)
                    c.recv(4096)
                    c.sendall(f"HTTP/1.1 {status} X\r\nContent-Length: 0\r\n\r\n".encode())
                    c.close()
                except (OSError, ssl.SSLError):
                    raw.close()
        threading.Thread(target=loop, daemon=True).start()
        return srv.getsockname()[1]
    return make


def test_http_ok_true_for_200(local_tls_server):
    port = local_tls_server(200)
    assert http_ok("127.0.0.1", port, "site.test", "site.test", timeout=3, mark=0)


def test_http_ok_false_for_403(local_tls_server):
    port = local_tls_server(403)
    assert not http_ok("127.0.0.1", port, "site.test", "site.test", timeout=3, mark=0)


def test_leaf_chains_to_local_ca():
    d = tempfile.mkdtemp()
    crt, key = init_ca(os.path.join(d, "ca"), ["example.test"])
    leaf_crt, _ = LeafIssuer(crt, key, os.path.join(d, "leaves")).leaf("www.example.test")
    r = subprocess.run(["openssl", "verify", "-CAfile", crt, leaf_crt], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_name_constraints_reject_out_of_scope_leaf():
    d = tempfile.mkdtemp()
    crt, key = init_ca(os.path.join(d, "ca"), ["example.test"])
    leaf_crt, _ = LeafIssuer(crt, key, os.path.join(d, "leaves")).leaf("www.google.com")
    r = subprocess.run(["openssl", "verify", "-CAfile", crt, leaf_crt], capture_output=True, text=True)
    assert r.returncode != 0 and "permitted subtree violation" in (r.stdout + r.stderr)


def test_rule_level_probe_path_is_used():
    seen = []

    def probe(ip, port, sni, host, path):
        seen.append(path)
        return False
    d = tempfile.mkdtemp()
    cfg = {"decoy_names": ["decoy.one"], "tunnel_socks5": None, "probe_path": "/",
           "verdict_ttl": 600, "rules": [{"suffix": "blocked.test", "mode": "auto",
                                          "probe_path": "/v2/settings"}]}
    Policy(cfg, os.path.join(d, "v.json"), probe=probe, addresses=lambda h, ip: [ip]).decide(
        "www.blocked.test", "1.2.3.4")
    assert seen and set(seen) == {"/v2/settings"}


def test_cached_unreachable_is_reprobed_after_forget_and_uses_new_tier():
    d = tempfile.mkdtemp()
    base = {"decoy_names": ["decoy.one"], "tunnel_socks5": None, "probe_path": "/",
            "verdict_ttl": 600, "rules": [{"suffix": "blocked.test", "mode": "auto"}]}
    cache = os.path.join(d, "v.json")
    no = dict(split_probe=lambda *a: False)
    no_exit = Policy(dict(base), cache, probe=lambda *a: False, addresses=lambda h, ip: [ip], **no)
    assert no_exit.decide("www.blocked.test", "1.2.3.4").mode == "unreachable"
    with_exit = Policy(dict(base, tunnel_socks5="127.0.0.1:9050"), cache, probe=lambda *a: False,
                       addresses=lambda h, ip: [ip], socks_probe=lambda *a: True, **no)
    with_exit.forget("www.blocked.test")
    assert with_exit.decide("www.blocked.test", "1.2.3.4").mode == "tunnel"


def test_hex_addr_matches_proc_net_tcp_format():
    from bypassd.proxy import _hex_addr
    assert _hex_addr("127.0.0.1", 8898, False) == "0100007F:22C2"


def test_check_direct_caches_and_reports_interception():
    calls = []

    def fake(ip, port, host):
        calls.append(host)
        return "intercepted"
    d = tempfile.mkdtemp()
    cfg = {"decoy_names": [], "tunnel_socks5": "127.0.0.1:9050", "probe_path": "/",
           "verdict_ttl": 600, "rules": []}
    p = Policy(cfg, os.path.join(d, "v.json"), direct_probe=fake, socks_probe=lambda *a: True,
               probe=lambda *a: False, addresses=lambda h, ip: [ip],
               split_probe=lambda *a: False)
    assert p.check_direct("www.twitch.tv", "1.2.3.4") == "intercepted"
    assert p.check_direct("www.twitch.tv", "1.2.3.4") == "intercepted"
    assert calls == ["www.twitch.tv"]
    p.forget("www.twitch.tv")
    assert p.decide_unlisted_blocked("www.twitch.tv", "1.2.3.4").mode == "tunnel"


def _real_client_hello(host):
    ctx = ssl.create_default_context()
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_side=False, server_hostname=host)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def _payloads(stream):
    """Concatenate the payloads of back-to-back TLS records (drops the record headers)."""
    out, i = b"", 0
    while i + 5 <= len(stream):
        ln = struct.unpack("!H", stream[i + 3:i + 5])[0]
        out += stream[i + 5:i + 5 + ln]
        i += 5 + ln
    return out


def test_split_strategies_preserve_the_clienthello():
    from bypassd.probe import SPLIT_STRATEGIES, split_hello
    hello = _real_client_hello("store.steampowered.com")
    for strategy in SPLIT_STRATEGIES:
        chunks = split_hello(hello, "store.steampowered.com", strategy)
        if strategy in ("tls1", "tlssni"):
            # record splits add a record header; the handshake payload must be unchanged
            assert _payloads(b"".join(chunks)) == _payloads(hello), strategy
        else:
            assert b"".join(chunks) == hello, strategy   # TCP splits: byte-identical


def test_tls_record_split_produces_two_valid_records():
    from bypassd.probe import split_hello
    hello = _real_client_hello("store.steampowered.com")
    a, b = split_hello(hello, "store.steampowered.com", "tls1")
    assert a[0] == 0x16 and b[0] == 0x16
    assert len(a) == 6                         # record header + 1 payload byte
    assert struct.unpack("!H", a[3:5])[0] == 1
    assert struct.unpack("!H", b[3:5])[0] == len(hello) - 6


def test_bytewise_head_covers_handshake_header_and_random():
    from bypassd.probe import BYTEWISE_HEAD, split_hello
    hello = _real_client_hello("store.steampowered.com")
    chunks = split_hello(hello, "store.steampowered.com", "bytewise")
    assert len(chunks) == BYTEWISE_HEAD + 1
    assert all(len(c) == 1 for c in chunks[:BYTEWISE_HEAD])


def test_pinned_host_goes_straight_to_a_tunnel_tier():
    d = tempfile.mkdtemp()
    cfg = {"decoy_names": ["decoy.one"], "tunnel_socks5": "127.0.0.1:9050", "probe_path": "/",
           "verdict_ttl": 600, "rules": [{"suffix": "blocked.test", "mode": "auto"}]}
    p = Policy(cfg, os.path.join(d, "v.json"), probe=lambda *a: True, addresses=lambda h, ip: [ip],
               socks_probe=lambda socks, host, path: True, split_probe=lambda *a: False)
    assert p.mark_pin_suspect("www.blocked.test")
    d2 = p.decide("www.blocked.test", "1.2.3.4")
    assert d2.mode == "tunnel" and d2.via == "tor"       # never the decoy again


def test_hostdial_passes_a_connected_socket(tmp_path):
    from bypassd import hostdial
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    dialer = hostdial.serve(str(tmp_path / "s"))
    old = hostdial._path
    try:
        hostdial.set_path(str(tmp_path / "s"))
        s = hostdial.connect("127.0.0.1", srv.getsockname()[1], timeout=5)
        peer, _ = srv.accept()
        s.sendall(b"hi")
        assert peer.recv(2) == b"hi"
        s.close()
        peer.close()
        with pytest.raises(OSError):
            hostdial.connect("127.0.0.1", 1, timeout=2)   # refused: reported, no fd
    finally:
        hostdial.set_path(old)
        dialer.close()
        srv.close()


def test_spliced_connection_survives_idle_client():
    """Regression: the ClientHello read timeout used to stay on the client socket, so a
    keep-alive connection idle for 30 s stopped forwarding (Roblox server hops failed)."""
    from bypassd.proxy import pipe
    a1, a2 = socket.socketpair()
    b1, b2 = socket.socketpair()
    a2.settimeout(0.2)                      # the proxy's side of the app connection
    a2.settimeout(None)                     # what handle() now does before splicing
    t = threading.Thread(target=pipe, args=(a2, b1), daemon=True)
    t.start()
    time.sleep(0.5)                         # idle longer than the old timeout
    a1.sendall(b"late request")
    b2.settimeout(2)
    assert b2.recv(64) == b"late request"
    a1.close()                              # app closes: the end is passed on
    assert b2.recv(64) == b""
    t.join(2)


def test_explicit_split_rule(tmp_path):
    cfg = {"decoy_names": [], "rules": [{"suffix": "example.com", "mode": "split"}],
           "probe_path": "/", "verdict_ttl": 600}
    p = Policy(cfg, str(tmp_path / "v.json"), split_probe=lambda *a: pytest.fail("no probing"))
    d = p.decide("www.example.com", "93.184.215.14")
    assert (d.mode, d.ip, d.via) == ("split", "93.184.215.14", "head8")


def test_cache_survives_concurrent_writers(tmp_path):
    """Regression: saving while another thread added entries raised
    'dictionary changed size during iteration' (seen on Windows with Steam)."""
    from bypassd.probe import Cache
    c = Cache(str(tmp_path / "v.json"))
    errors = []

    def writer(n):
        try:
            for i in range(300):
                c.put(f"h{n}-{i}:443", {"mode": "split"})
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    ts = [threading.Thread(target=writer, args=(n,)) for n in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert not errors
    assert len(Cache(str(tmp_path / "v.json")).data) == 2400


# ---------------------------------------------------------------- relay checks the real certificate (0.6.1)

def test_cert_matches_names_and_wildcards():
    from bypassd.probe import cert_matches
    cert = {"subjectAltName": (("DNS", "dmx.upc.ubisoft.com"), ("DNS", "*.ubi.com"))}
    assert cert_matches(cert, "DMX.UPC.UBISOFT.COM.")
    assert cert_matches(cert, "static3.ubi.com")
    assert not cert_matches(cert, "a.b.ubi.com")          # a wildcard covers one label only
    assert not cert_matches(cert, "ubi.com")
    assert not cert_matches(cert, "login.example.edu")
    assert not cert_matches({}, "dmx.upc.ubisoft.com")


def test_relay_ok_checks_chain_and_real_name(monkeypatch):
    from bypassd import probe
    d = tempfile.mkdtemp()
    ca, cakey = init_ca(os.path.join(d, "ca"), ["test"])
    leaf, leafkey = LeafIssuer(ca, cakey, os.path.join(d, "leaves")).leaf("site.test")
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(leaf, leafkey)
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(8)

    def loop():
        while True:
            try:
                raw, _ = srv.accept()
            except OSError:
                return
            try:
                sctx.wrap_socket(raw, server_side=True).close()
            except (OSError, ssl.SSLError):
                raw.close()
    threading.Thread(target=loop, daemon=True).start()
    port = srv.getsockname()[1]
    ctx = ssl.create_default_context(cafile=ca)
    ctx.check_hostname = False
    monkeypatch.setattr(probe, "_RELAY_CTX", ctx)
    try:
        assert probe.relay_ok("127.0.0.1", port, None, "site.test", timeout=3, mark=0)        # no name sent
        assert probe.relay_ok("127.0.0.1", port, "decoy.one", "site.test", timeout=3, mark=0)
        assert not probe.relay_ok("127.0.0.1", port, None, "other.test", timeout=3, mark=0)   # wrong cert
        plain = ssl.create_default_context()                  # public roots only: chain refused
        plain.check_hostname = False
        monkeypatch.setattr(probe, "_RELAY_CTX", plain)
        assert not probe.relay_ok("127.0.0.1", port, None, "site.test", timeout=3, mark=0)
    finally:
        srv.close()


def test_decoy_candidates_include_no_name_unless_relay_is_off():
    from bypassd.policy import decoy_candidates
    assert decoy_candidates({"decoy_names": ["a.example"]}) == ["a.example", None]
    assert decoy_candidates({"decoy_names": ["a.example"], "relay": False}) == []
    assert decoy_candidates({"decoy_names": []}) == []          # empty list: relay off, as before


def test_expired_leaf_is_reissued():
    from bypassd import ca as camod
    d = tempfile.mkdtemp()
    crt, key = init_ca(os.path.join(d, "ca"), ["test"])
    iss = LeafIssuer(crt, key, os.path.join(d, "leaves"))
    first, _ = iss.leaf("a.test")
    assert not camod._expires_soon(first)
    assert camod._expires_soon(first, margin=40 * 86400)     # issued for 30 days
    before = open(first).read()
    iss._cache.clear()
    orig = camod._expires_soon
    camod._expires_soon = lambda c, margin=86400: True
    try:
        again, _ = iss.leaf("a.test")
    finally:
        camod._expires_soon = orig
    assert open(again).read() != before


def test_version_is_the_same_in_both_places():
    """The release workflow refuses to publish when these differ: catch it at push time."""
    import re
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "pyproject.toml")) as fh:
        toml = re.search(r'^version = "(.*)"', fh.read(), re.M).group(1)
    from bypassd import __version__
    assert toml == __version__
