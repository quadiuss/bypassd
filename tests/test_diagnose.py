"""bypass diagnose: against small local "networks" that filter, forge or work, with real TLS."""
import os
import socket
import ssl
import struct
import sys
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from bypassd import diagnose, probe, x509lite  # noqa: E402

SITE = "www.test.example"


@pytest.fixture
def network(tmp_path, monkeypatch):
    """network(kind) -> port of a server for SITE behind a network of that kind."""
    good, goodk = x509lite.make_ca("Public CA", ["test.example"])
    forged, forgedk = x509lite.make_ca("Hotel Wi-Fi", ["test.example"])
    (tmp_path / "ca.pem").write_text(good)
    monkeypatch.setattr(probe, "_VERIFY_CTX", ssl.create_default_context(cafile=str(tmp_path / "ca.pem")))

    def context(ca, key, name):
        crt, k = x509lite.make_leaf(SITE, ca, key)
        f = tmp_path / f"{name}.pem"
        f.write_text(crt + k)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(f))
        return ctx
    real, fake = context(good, goodk, "real"), context(forged, forgedk, "fake")

    def start(kind):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)

        def one(c):
            c.settimeout(5)
            try:
                c.recv(1, socket.MSG_PEEK)
                threading.Event().wait(0.02)
                first = c.recv(65536, socket.MSG_PEEK)
                named = SITE.encode() in first                  # what a first-packet filter sees
                if kind == "sni" and named or kind == "dead":
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    c.close()
                    return
                forge = kind == "forge-all" or kind == "forge" and named
                with (fake if forge else real).wrap_socket(c, server_side=True) as t:
                    t.recv(1)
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
        return srv.getsockname()[1]
    return start


@pytest.mark.parametrize("kind,verdict,helps", [
    ("open", "open", False), ("sni", "sni", True), ("forge", "intercepted", True),
    ("forge-all", "untrusted", False), ("dead", "unclear", False)])
def test_each_kind_of_network_is_recognised(network, kind, verdict, helps):
    seen = []
    r = diagnose.diagnose(SITE, port=network(kind), ip="127.0.0.1", progress=seen.append, timeout=2)
    assert (r["verdict"], r["bypass_helps"]) == (verdict, helps), r
    assert seen == r["steps"] and all(s["text"] for s in seen)
    if verdict in ("intercepted", "untrusted"):
        assert "Hotel Wi-Fi" in r["text"]


def test_closed_port_and_names(monkeypatch):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert diagnose.diagnose(SITE, port=port, ip="127.0.0.1")["verdict"] == "address"
    with pytest.raises(ValueError):
        diagnose.diagnose("not a site")


@pytest.mark.parametrize("system,other,verdict", [
    ([], ["93.184.216.34"], "dns"), (["0.0.0.0"], ["93.184.216.34"], "dns"),
    ([], None, "offline"), ([], [], "missing")])
def test_name_lookup_verdicts(monkeypatch, system, other, verdict):
    monkeypatch.setattr(diagnose, "system_addresses", lambda h: system)
    monkeypatch.setattr(diagnose, "independent_addresses", lambda h, t: other)
    assert diagnose.diagnose("blocked.example")["verdict"] == verdict


def test_sign_in_page_is_told_from_a_sites_own_ca():
    f = {"host": "x.example", "dns": {"system": ["1.2.3.4"], "sinkhole": False}, "tcp": {"ok": True},
         "tls": {"result": "untrusted", "issuer": "Portal"}, "neutral": {"result": "answered"}, "splits_ok": []}
    assert diagnose.conclude({**f, "control": {"result": "untrusted", "issuer": "Portal"}})[0] == "portal"
    assert diagnose.conclude({**f, "control": {"result": "verified"}})[0] == "untrusted"
