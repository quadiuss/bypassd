"""Relay certificates made without openssl (x509lite) and the Windows relay CA life cycle."""
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from bypassd import x509lite, winrelay  # noqa: E402
from bypassd.policy import decoy_candidates  # noqa: E402

HAVE_OPENSSL = bool(shutil.which("openssl"))


@pytest.fixture(scope="module")
def ca(tmp_path_factory):
    d = tmp_path_factory.mktemp("ca")
    cert, key = x509lite.make_ca("bypass relay CA (this PC only)", ["dmx.upc.ubisoft.com", "test"])
    (d / "ca.crt").write_text(cert)
    (d / "ca.key").write_text(key)
    return d, cert, key


def _leaf(d, host, cert, key):
    c, k = x509lite.make_leaf(host, cert, key)
    (d / f"{host}.crt").write_text(c)
    (d / f"{host}.key").write_text(k)
    return str(d / f"{host}.crt"), str(d / f"{host}.key")


@pytest.mark.skipif(not HAVE_OPENSSL, reason="needs the openssl command to cross-check")
@pytest.mark.parametrize("host,ok", [("dmx.upc.ubisoft.com", True), ("a.dmx.upc.ubisoft.com", True),
                                     ("site.test", True), ("upc.ubisoft.com", False),
                                     ("www.google.com", False)])
def test_openssl_accepts_leaves_and_enforces_name_constraints(ca, host, ok):
    d, cert, key = ca
    crt, _ = _leaf(d, host, cert, key)
    r = subprocess.run(["openssl", "verify", "-x509_strict", "-purpose", "sslserver",
                        "-CAfile", str(d / "ca.crt"), crt], capture_output=True, text=True)
    assert (r.returncode == 0) == ok, r.stdout + r.stderr


def test_python_tls_handshake_with_python_made_certificates(ca):
    d, cert, key = ca
    crt, k = _leaf(d, "site.test", cert, key)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(crt, k)                              # the PKCS#1 key loads
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        c, _ = srv.accept()
        with sctx.wrap_socket(c, server_side=True) as s:
            s.sendall(b"hi")

    threading.Thread(target=serve, daemon=True).start()
    cctx = ssl.create_default_context(cafile=str(d / "ca.crt"))   # strict X.509 checks included
    with cctx.wrap_socket(socket.create_connection(srv.getsockname()), server_hostname="site.test") as s:
        assert s.recv(2) == b"hi"
    srv.close()


def test_key_round_trip_and_thumbprint(ca):
    _, cert, key = ca
    n, e, dd, p, q = x509lite.load_key(key)
    assert n == p * q and pow(pow(42, e, n), dd, n) == 42
    assert len(x509lite.thumbprint(cert)) == 40


class FakeStore:
    def __init__(self, accept=True, removable=True):
        self.certs, self.accept, self.added, self.removable = set(), accept, 0, removable

    @staticmethod
    def available():
        return True

    def add(self, crt):
        self.added += 1
        if self.accept:
            with open(crt) as fh:
                self.certs.add(x509lite.thumbprint(fh.read()))
        return self.accept

    def remove(self, thumb):
        if self.removable:
            self.certs.discard(thumb)
        return self.removable

    def has(self, thumb):
        return thumb in self.certs


def test_relay_ca_life_cycle(tmp_path, monkeypatch):
    monkeypatch.setenv("BYPASSD_PURE_X509", "1")
    sd, store, said = str(tmp_path), FakeStore(), []
    assert winrelay.ensure(sd, ["DMX.upc.ubisoft.com"], store, said.append) == "ok"
    first = winrelay._load(sd)["thumbprint"]
    assert store.certs == {first} and "dmx.upc.ubisoft.com" in said[0]
    assert os.path.exists(tmp_path / "leaves" / "dmx.upc.ubisoft.com.v2.crt")     # made up front
    assert winrelay.ensure(sd, ["dmx.upc.ubisoft.com"], store, said.append) == "ok"
    assert store.added == 1                                   # same list: nothing to do
    assert winrelay.ensure(sd, ["dmx.upc.ubisoft.com", "x.ubi.com"], store, said.append) == "ok"
    second = winrelay._load(sd)["thumbprint"]
    assert second != first and store.certs == {second}        # old CA removed from Windows
    assert winrelay.status(sd, store) == "ok"
    assert winrelay.ensure(sd, [], store, said.append) == "off"
    assert store.certs == set() and not os.path.exists(tmp_path / "ca")
    assert winrelay.status(sd, store) == "off"


def test_relay_declined_then_repaired(tmp_path, monkeypatch):
    monkeypatch.setenv("BYPASSD_PURE_X509", "1")
    sd = str(tmp_path)
    store = FakeStore(accept=False)
    assert winrelay.ensure(sd, ["dmx.upc.ubisoft.com"], store, lambda *_: None) == "declined"
    assert winrelay.status(sd, store) == "not trusted"
    thumb = winrelay._load(sd)["thumbprint"]
    store.accept = True
    assert winrelay.ensure(sd, ["dmx.upc.ubisoft.com"], store, lambda *_: None) == "ok"
    assert winrelay._load(sd)["thumbprint"] == thumb          # same CA, now trusted


def test_windows_uses_the_relay_only_for_relay_sites():
    assert decoy_candidates({"decoy_names": [], "relay": "rules"}) == []
    assert decoy_candidates({"decoy_names": [], "relay": "rules"}, explicit=True) == [None]
    assert decoy_candidates({"decoy_names": [], "relay": False}, explicit=True) == []


def test_cli_block_relay_on_windows(tmp_path, monkeypatch, capsys):
    from bypassd import cli
    monkeypatch.setattr(cli, "IS_WINDOWS", True)
    monkeypatch.setenv("BYPASSD_CONFIG", str(tmp_path / "config.json"))
    monkeypatch.setenv("BYPASSD_STATE", str(tmp_path / "state"))
    seen = []
    monkeypatch.setattr(winrelay, "ensure", lambda sd, domains, *a, **k: seen.append(domains) or "ok")
    monkeypatch.setattr(winrelay, "off", lambda sd, *a, **k: seen.append("off") or 0)
    assert cli.main(["block", "dmx.upc.ubisoft.com", "--relay"]) == 0
    assert "mode relay" in capsys.readouterr().out
    assert cli.main(["unblock", "dmx.upc.ubisoft.com"]) == 0
    assert cli.main(["block", "dmx.upc.ubisoft.com", "--relay"]) == 0
    assert cli.main(["relay", "--off"]) == 0
    assert seen == [["dmx.upc.ubisoft.com"], [], ["dmx.upc.ubisoft.com"], "off"]


def test_failed_removal_is_not_forgotten(tmp_path, monkeypatch):
    monkeypatch.setenv("BYPASSD_PURE_X509", "1")
    sd, said = str(tmp_path), []
    store = FakeStore()
    winrelay.ensure(sd, ["dmx.upc.ubisoft.com"], store, said.append)
    store.removable = False                       # the user declines the removal dialog
    assert winrelay.off(sd, store, said.append) == 1
    assert "STILL trusted" in said[-1] and winrelay._load(sd)        # record kept
    assert winrelay.ensure(sd, ["other.ubi.com"], store, said.append) == "declined"
    store.removable = True
    assert winrelay.off(sd, store, said.append) == 0 and store.certs == set()


def test_status_notices_a_changed_site_list(tmp_path, monkeypatch):
    monkeypatch.setenv("BYPASSD_PURE_X509", "1")
    sd, store = str(tmp_path), FakeStore()
    winrelay.ensure(sd, ["dmx.upc.ubisoft.com"], store, lambda *_: None)
    assert winrelay.status(sd, store, domains=["dmx.upc.ubisoft.com"]) == "ok"
    assert winrelay.status(sd, store, domains=["dmx.upc.ubisoft.com", "x.ubi.com"]) == "stale"


@pytest.mark.skipif(not HAVE_OPENSSL, reason="needs openssl")
def test_leaves_follow_the_tool_that_made_their_ca(tmp_path, monkeypatch):
    from bypassd.ca import LeafIssuer, init_ca
    crt, key = init_ca(str(tmp_path / "ca"), ["test"], pure=False)          # PKCS#8 key
    assert "BEGIN PRIVATE KEY" in open(key).read()
    assert x509lite.load_key(open(key).read())[0] > 0                       # loads too
    monkeypatch.setenv("BYPASSD_PURE_X509", "1")
    leaf, _ = LeafIssuer(crt, key, str(tmp_path / "leaves")).leaf("a.test")
    r = subprocess.run(["openssl", "verify", "-CAfile", crt, leaf], capture_output=True)
    assert r.returncode == 0


def test_running_issuer_notices_a_replaced_ca(tmp_path, monkeypatch):
    import time
    monkeypatch.setenv("BYPASSD_PURE_X509", "1")
    from bypassd.ca import LeafIssuer, init_ca
    d = tmp_path / "ca"
    crt, key = init_ca(str(d), ["test"])
    iss = LeafIssuer(crt, key, str(tmp_path / "leaves"))
    first = open(iss.leaf("a.test")[0]).read()
    shutil.rmtree(d)
    shutil.rmtree(tmp_path / "leaves")
    time.sleep(0.05)
    init_ca(str(d), ["test"])                                   # another CA, same paths
    leaf, _ = iss.leaf("a.test")
    assert open(leaf).read() != first
    if HAVE_OPENSSL:
        assert subprocess.run(["openssl", "verify", "-CAfile", crt, leaf], capture_output=True).returncode == 0


@pytest.mark.skipif(not HAVE_OPENSSL, reason="needs openssl")
def test_relay_leaf_names_a_valid_revocation_list(tmp_path, monkeypatch):
    monkeypatch.setenv("BYPASSD_PURE_X509", "1")
    sd = str(tmp_path)
    winrelay.ensure(sd, ["dmx.upc.ubisoft.com"], FakeStore(), lambda *_: None)
    leaf = tmp_path / "leaves" / "dmx.upc.ubisoft.com.v2.crt"
    cdp = subprocess.run(["openssl", "x509", "-in", str(leaf), "-noout", "-ext", "crlDistributionPoints"],
                         capture_output=True, text=True).stdout
    port = winrelay.crl_port(sd)
    assert f"URI:http://127.0.0.1:{port}/bypass-relay.crl" in cdp
    srv = winrelay.CrlServer(sd).start()
    try:
        import urllib.request
        got = urllib.request.urlopen(f"http://127.0.0.1:{port}/bypass-relay.crl", timeout=5).read()
        assert got == open(winrelay.crl_path(sd), "rb").read()
        assert winrelay.CrlServer(sd).start().sock is None          # second run: port taken, no-op
    finally:
        srv.stop()
    pem = tmp_path / "crl.pem"
    subprocess.run(["openssl", "crl", "-inform", "DER", "-in", winrelay.crl_path(sd), "-out", str(pem)], check=True)
    r = subprocess.run(["openssl", "verify", "-crl_check", "-CAfile", str(tmp_path / "ca" / "ca.crt"),
                        "-CRLfile", str(pem), str(leaf)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
