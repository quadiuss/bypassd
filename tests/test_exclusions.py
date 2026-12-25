"""Exclusions (sites and programs that skip bypass), and the direct path they take."""
import json
import os
import socket
import sys
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from bypassd import frontproxy, proxy as proxymod  # noqa: E402
from bypassd.exclusions import Exclusions, is_local, normalise_site  # noqa: E402
from bypassd.policy import DEFAULTS, Decision  # noqa: E402


@pytest.mark.parametrize("text,site", [
    ("example.edu", "example.edu"), (" HTTPS://www.Example.edu:8443/a?b=1 ", "www.example.edu"),
    ("*.example.edu", "example.edu"), ("user@example.edu.", "example.edu"), ("http://10.1.2.3/x", "10.1.2.3"),
    ("bücher.example", "xn--bcher-kva.example"), ("[2001:db8::1]:443", "2001:db8::1")])
def test_normalise_site(text, site):
    assert normalise_site(text) == site


@pytest.mark.parametrize("text", ["", "localhost", "two words", "exa mple.com", "a..b", ";evil.com;*", "-x.com", None, 5])
def test_normalise_site_rejects(text):
    with pytest.raises(ValueError):
        normalise_site(text)


def test_matching_and_exception_list():
    e = Exclusions({"sites": ["example.edu", "bad entry", "10.1.2.3"], "apps": [{"exe": "Zoom.exe", "name": "Zoom"}, "x.exe", 7 and {}]})
    assert e.site("example.edu") and e.site("LIB.example.edu.") and e.site("10.1.2.3")
    assert not e.site("notexample.edu") and not e.site("") and not e.site(None)
    assert e.app("ZOOM.EXE") == "Zoom" and e.app("x.exe") and e.app("chrome.exe") is None
    assert e.override_entries() == ["example.edu", "*.example.edu", "10.1.2.3"]


def test_list_is_followed_while_running(tmp_path):
    f, now = tmp_path / "config.json", [0.0]
    f.write_text(json.dumps({"exclude": {"sites": ["a.example"]}}))
    e = Exclusions(path=str(f), clock=lambda: now[0])
    assert e.sites == ("a.example",)
    f.write_text(json.dumps({"exclude": {"sites": ["a.example", "b.example"]}}))
    assert not e.refresh() and e.site("b.example") is None      # looked at most once a second
    now[0] = 2
    assert e.refresh() and e.site("b.example")
    f.write_text("{ half written")
    now[0] = 4
    assert not e.refresh() and e.site("b.example")              # unreadable: the list stays


def test_is_local():
    assert all(is_local(x) for x in ("10.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "fe80::1%3", "127.0.0.1"))
    assert not any(is_local(x) for x in ("8.8.8.8", "2606:4700::1111", "example.com"))


# ---------------------------------------------------------------- the path of a connection

def _server(answer):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    got = []

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            got.append(c.recv(65536))
            c.sendall(answer)
            c.close()
    threading.Thread(target=loop, daemon=True).start()
    return s, got


def _hello(name):
    import ssl
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    o = ssl.create_default_context().wrap_bio(inc, out, server_hostname=name)
    try:
        o.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


@pytest.fixture
def px(tmp_path, monkeypatch):
    cfg = {**DEFAULTS, "prewarm_enabled": False, "decoy_names": [], "relay": False}
    p = frontproxy.FrontProxy(cfg, str(tmp_path))
    lines = []
    monkeypatch.setattr(proxymod, "log", lambda *a: lines.append(" ".join(map(str, a))))
    monkeypatch.setattr(frontproxy, "log", lambda *a: lines.append(" ".join(map(str, a))))
    p.lines = lines
    return p


def _through(px, name, data):
    c, peer = socket.socketpair()
    t = threading.Thread(target=lambda: (px.route(c, px.ip, px.port_, name), c.close()), daemon=True)
    t.start()
    peer.sendall(data)
    peer.shutdown(socket.SHUT_WR)
    peer.settimeout(10)
    out = b""
    while True:
        d = peer.recv(65536)
        if not d:
            break
        out += d
    t.join(10)
    return out


ANSWER = b"\x16\x03\x03\x00\x04real"


@pytest.mark.parametrize("why", ["excluded site", "local network", "excluded app: Zoom"])
def test_left_alone_connections_are_never_raced(px, monkeypatch, why):
    srv, got = _server(ANSWER)
    px.ip, px.port_ = srv.getsockname()
    monkeypatch.setattr(proxymod, "race", lambda *a, **k: pytest.fail("raced"))
    if why != "local network":
        monkeypatch.setattr(proxymod, "is_local", lambda ip: False)
    if why == "excluded site":
        px.exclusions = Exclusions({"sites": ["example.edu"]})
    if why.endswith("Zoom"):
        px.client_program = lambda c: "Zoom"
    hello = _hello("lib.example.edu")
    assert _through(px, "lib.example.edu", hello) == ANSWER
    assert got == [hello]                                       # untouched, in one piece
    assert px.lines == [f"lib.example.edu:{px.port_} -> passthrough ({why})"]


def test_a_site_bypass_cannot_verify_is_left_to_the_app(px, monkeypatch):
    """Old TLS or client certificates (internal sites): bypass's own check fails, the app's works."""
    srv, got = _server(ANSWER)
    px.ip, px.port_ = srv.getsockname()
    monkeypatch.setattr(proxymod, "is_local", lambda ip: False)
    monkeypatch.setattr(proxymod, "race", lambda *a, **k: None)
    monkeypatch.setattr(px.policy, "fallback", lambda *a: Decision("unreachable", reason="x"))
    assert _through(px, "old.example.edu", _hello("old.example.edu")) == ANSWER
    assert "unverified" in px.lines[0]


def test_a_dead_site_is_still_reported_as_failed(px, monkeypatch):
    srv, _ = _server(b"")
    px.ip, px.port_ = srv.getsockname()
    assert _through(px, "gone.example", _hello("gone.example")) == b""
    assert "unreachable: closed before" in px.lines[-1]


def test_a_listed_blocked_site_is_handled_even_at_a_local_address(px):
    px.cfg["rules"] = [{"suffix": "blocked.example", "mode": "auto"}]
    assert px.leave_alone("127.0.0.2", "blocked.example", None) is None
    assert px.leave_alone("127.0.0.2", "other.example", None) == "local network"


def test_plain_http_details(px):
    """Expect: 100-continue is answered (the body comes only after that); a URL without a path."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port, got = srv.getsockname()[1], []

    def serve():
        c, _ = srv.accept()
        data = b""
        while b"body!" not in data:
            data += c.recv(1000)
        got.append(data)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    proxy_port = px.start()
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as c:
        c.sendall(f"POST http://127.0.0.1:{port}?q=1 HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n"
                  "Content-Length: 5\r\n\r\n".encode())
        assert c.recv(1000).startswith(b"HTTP/1.1 100")
        c.sendall(b"body!")
        assert b"200 OK" in c.recv(1000)
    px.stop()
    assert got[0].startswith(b"POST /?q=1 HTTP/1.1\r\n") and b"xpect" not in got[0]


def test_command_line_and_old_configs(tmp_path, capsys):
    from bypassd import cli
    f = tmp_path / "config.json"
    f.write_text('{"rules": []}')                               # from a version without exclusions
    cli.ensure_config(str(f))
    assert json.loads(f.read_text())["exclude"] == {"sites": [], "apps": []}
    run = lambda *a: cli.main([f"--config={f}", *a])            # noqa: E731
    run("exclude", "https://lab.example.edu/x")
    run("exclude", r"C:\Apps\Zoom.exe")
    ex = json.loads(f.read_text())["exclude"]
    assert ex["sites"] == ["lab.example.edu"] and ex["apps"][0]["exe"] == "zoom.exe"
    run("exclude", "zoom.exe", "--remove")
    run("exclude")
    assert json.loads(f.read_text())["exclude"]["apps"] == [] and "lab.example.edu" in capsys.readouterr().out
