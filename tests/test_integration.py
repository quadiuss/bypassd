"""End-to-end tests through `bypass run` (pasta netns + nft redirect + proxy).

Needs: pasta, nft, bash, curl, and a live network. Set BYPASSD_INTEGRATION=1 to run.
Each test uses its own state dir (fresh CA and verdict cache).
"""
import json
import os
import shutil
import subprocess
import sys
import importlib.util

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(ROOT, "tests")

pytestmark = pytest.mark.skipif(
    os.environ.get("BYPASSD_INTEGRATION") != "1"
    or not all(shutil.which(b) for b in ("pasta", "nft", "bash", "curl")),
    reason="set BYPASSD_INTEGRATION=1 and install pasta, nft, curl",
)


@pytest.fixture
def state(tmp_path):
    env = dict(os.environ, BYPASSD_STATE=str(tmp_path / "state"), PYTHONPATH=ROOT,
               BYPASSD_CONFIG=os.path.join(ROOT, "etc", "bypassd.json"))
    return env


def bypass_run(env, cmd, config=None, timeout=180):
    args = [sys.executable, "-m", "bypassd.cli", "run"]
    if config:
        args += ["--config", config]
    args += ["--", *cmd]
    return subprocess.run(args, cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout)


def test_curl_blocked_host_via_decoy(state):
    r = bypass_run(state, ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                           "--max-time", "30", "https://store.steampowered.com/"])
    assert r.stdout.strip() == "200", r.stdout + r.stderr


def test_python_tls_stack_blocked_host_via_decoy(state, tmp_path):
    script = tmp_path / "get.py"
    script.write_text(
        "import sys, urllib.request\n"
        "print(urllib.request.urlopen(f'https://{sys.argv[1]}/', timeout=30).status)\n")
    r = bypass_run(state, [sys.executable, str(script), "store.steampowered.com"])
    assert r.stdout.strip().splitlines()[-1] == "200", r.stdout + r.stderr


def test_unfiltered_host_is_passthrough(state):
    r = bypass_run(state, ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                           "--max-time", "30", "https://www.wikipedia.org/"])
    assert r.stdout.strip() == "200", r.stdout + r.stderr
    # a split may win one race by chance; bypass then notices that direct works too
    assert "passthrough" in r.stderr or "works directly too" in r.stderr, r.stderr


def test_api_steampowered_reachable_without_tor(state):
    """api.steampowered.com refuses the decoy relay and used to need Tor. The split path reaches it
    directly, with the real certificate (verified: tls1 split)."""
    r = bypass_run(state, ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "60",
                           "https://api.steampowered.com/ISteamWebAPIUtil/GetServerInfo/v1/"])
    assert r.stdout.strip() == "200", r.stdout + r.stderr
    # split where the network filters the name, direct where it does not
    assert "api.steampowered.com:443 -> split" in r.stderr or "-> passthrough (raced plain" in r.stderr, r.stderr


def test_tunnel_mode_routes_through_socks5(state, tmp_path):
    cfg = tmp_path / "tunnel.json"
    cfg.write_text(json.dumps({
        "decoy_names": ["www.wikipedia.org"],
        "tunnel_socks5": "127.0.0.1:1081",
        "rules": [{"suffix": "wikipedia.org", "mode": "tunnel"}],
    }))
    fake = os.path.join(TESTS, "fake_socks5.py")
    # The exit runs via --pre (namespace root, can mark its sockets), like Tor does.
    r = subprocess.run([sys.executable, "-m", "bypassd.cli", "run", "--config", str(cfg),
                        "--pre", f"python3 {fake} 1081", "--",
                        "sh", "-c", "sleep 1; curl -sS -o /dev/null -w '%{http_code}' --max-time 30 "
                        "https://www.wikipedia.org/"],
                       cwd=ROOT, env=state, capture_output=True, text=True, timeout=180)
    assert r.stdout.strip().endswith("200"), r.stdout + r.stderr
    assert "-> tunnel" in r.stderr


def test_gnutls_client_no_flags_trusts_via_system_mounts(state, tmp_path):
    """wget (GnuTLS) with NO trust options: works only because the system CA paths are bind-mounted."""
    cfg = tmp_path / "sys.json"
    cfg.write_text(json.dumps({"decoy_names": ["www.wikipedia.org"], "tunnel_socks5": None,
                               "probe_path": "/", "verdict_ttl": 600, "system_trust": True,
                               "rules": [{"suffix": "steampowered.com", "mode": "auto"}]}))
    r = bypass_run(state, ["sh", "-c", "wget -q -O /dev/null https://store.steampowered.com/ && echo WGET_OK"],
                   config=str(cfg))
    assert "WGET_OK" in r.stdout, r.stdout + r.stderr


def test_udp443_block_forces_tcp_fallback(state, tmp_path):
    cfg = tmp_path / "quic.json"
    cfg.write_text(json.dumps({"decoy_names": ["www.wikipedia.org"], "tunnel_socks5": None,
                               "probe_path": "/", "verdict_ttl": 600, "block_udp443": True,
                               "rules": [{"suffix": "steampowered.com", "mode": "auto"}]}))
    strict = bypass_run(state, ["curl", "-sS", "-o", "/dev/null", "--max-time", "20",
                                "--http3-only", "https://cloudflare-quic.com/"], config=str(cfg))
    assert strict.returncode != 0
    fallback = bypass_run(state, ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                                  "--max-time", "25", "--http3", "https://cloudflare-quic.com/"], config=str(cfg))
    assert fallback.stdout.strip() == "200", fallback.stdout + fallback.stderr


@pytest.mark.skipif(os.environ.get("BYPASSD_TOR") != "1" or not shutil.which("tor"),
                    reason="set BYPASSD_TOR=1 and install tor (uses the live Tor network)")
def test_tor_exit_tunnel_reaches_blocked_api(state, tmp_path):
    """Real SOCKS5 exit: a private, client-only Tor instance inside the namespace."""
    torrc = tmp_path / "torrc"
    torrc.write_text(f"SocksPort 127.0.0.1:9050\nClientOnly 1\nLog notice file {tmp_path}/tor.log\n")
    cfg = tmp_path / "tor.json"
    cfg.write_text(json.dumps({"decoy_names": ["www.wikipedia.org"], "tunnel_socks5": "127.0.0.1:9050",
                               "probe_path": "/", "verdict_ttl": 600, "system_trust": True,
                               "rules": [{"suffix": "api.steampowered.com", "mode": "tunnel"}]}))
    script = (f"tor -f {torrc} --DataDirectory {tmp_path}/tor-data >/dev/null 2>&1 & "
              f"for i in $(seq 400); do grep -q 'Bootstrapped 100%' {tmp_path}/tor.log 2>/dev/null && break; sleep 1; done; "
              "curl -sS -o /dev/null -w '%{http_code}' --max-time 60 https://api.steampowered.com/ISteamWebAPIUtil/GetServerInfo/v1/")
    r = bypass_run(state, ["sh", "-c", script], config=str(cfg), timeout=600)
    assert r.stdout.strip().endswith("200"), r.stdout + r.stderr


def test_no_self_dial_loop(state):
    """Regression: a direct connection to the proxy's own port must not spawn a dial-yourself cascade."""
    r = bypass_run(state, ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                           "--max-time", "30", "https://www.wikipedia.org/"])
    assert r.stdout.strip() == "200", r.stdout + r.stderr
    assert len(r.stderr.splitlines()) < 50, f"log flood ({len(r.stderr.splitlines())} lines)"


@pytest.mark.skipif(os.environ.get("BYPASSD_FLATPAK") != "1" or not shutil.which("flatpak"),
                    reason="set BYPASSD_FLATPAK=1 and install a flatpak app (uses org.vinegarhq.Sober's runtime)")
def test_flatpak_sandbox_gets_trust_via_env(state):
    """Regression: env trust vars must not leak into a Flatpak sandbox that cannot read them."""
    cmd = ["flatpak", "run", "--command=sh", "org.vinegarhq.Sober", "-c",
           "curl -sS -o /dev/null -w '%{http_code}' --max-time 60 https://store.steampowered.com/"]
    r = bypass_run(state, cmd)
    assert r.stdout.strip().endswith("200"), r.stdout + r.stderr


def test_ipv6_local_origin_through_proxy(state, tmp_path):
    """IPv6 path, fully local: a v6 origin on the namespace's loopback, reached through the
    redirect, original destination recovered, passthrough, reply returned. No external IPv6 needed.
    The address and origin are set up in --pre (namespace root); the app itself runs as the user."""
    helper = os.path.join(TESTS, "ipv6_echo.py")
    addr = "2001:db8:77::1"
    pre = f"ip -6 addr add {addr}/128 dev lo && python3 {helper} server {addr} 443"
    r = subprocess.run([sys.executable, "-m", "bypassd.cli", "run", "--pre", pre, "--",
                        "sh", "-c", f"sleep 1; python3 {helper} client {addr} 443"],
                       cwd=ROOT, env=state, capture_output=True, text=True, timeout=180)
    assert "ECHO:PING" in r.stdout, r.stdout + r.stderr
    assert f"{addr}:443" in r.stderr and "passthrough" in r.stderr, r.stderr


@pytest.mark.skipif(importlib.util.find_spec("cryptography") is None, reason="the pinned client needs cryptography")
def test_pinned_client_works_via_split_keeps_real_certificate(state, tmp_path):
    """A certificate-pinned client needs the REAL certificate. The split path keeps it (the server's
    own key reaches the client), so the pinned client succeeds with no tunnel and no decoy."""
    client = os.path.join(ROOT, "tests", "clients", "pinned_get.py")
    cfg = tmp_path / "auto.json"
    cfg.write_text(json.dumps({"decoy_names": ["www.wikipedia.org"], "tunnel_socks5": None,
                               "probe_path": "/", "verdict_ttl": 600, "system_trust": True,
                               "rules": [{"suffix": "steampowered.com", "mode": "auto"}]}))
    def run(args):
        return subprocess.run([sys.executable, "-m", "bypassd.cli", "run", "--config", str(cfg), "--",
                               sys.executable, client, *args], cwd=ROOT, env=state,
                              capture_output=True, text=True, timeout=600)
    pin = run(["learn", "store.steampowered.com"]).stdout.strip().splitlines()[-1]
    assert pin.startswith("sha256/"), pin
    r = run(["check", "store.steampowered.com", pin])
    assert "pinned GET HTTP/1.1 200" in r.stdout, r.stdout + r.stderr


@pytest.mark.skipif(os.environ.get("BYPASSD_TOR") != "1" or not shutil.which("tor"),
                    reason="set BYPASSD_TOR=1 and install tor")
def test_decoy_relay_breaks_pinned_clients(state, tmp_path):
    """Why decoy is the last resort for apps: the relay presents our key, so a pinned client refuses it."""
    client = os.path.join(ROOT, "tests", "clients", "pinned_get.py")
    cfg = tmp_path / "decoy.json"
    cfg.write_text(json.dumps({"decoy_names": ["www.wikipedia.org"], "tunnel_socks5": None,
                               "probe_path": "/", "verdict_ttl": 600, "system_trust": True,
                               "rules": [{"suffix": "steampowered.com", "mode": "decoy"}]}))
    # the real key, learned directly from the server through a plain (non-decoy) rule
    learn_cfg = tmp_path / "learn.json"
    learn_cfg.write_text(json.dumps({"decoy_names": [], "tunnel_socks5": None,
                                     "rules": [{"suffix": "steampowered.com", "mode": "passthrough"}]}))
    pin = subprocess.run([sys.executable, "-m", "bypassd.cli", "run", "--config", str(learn_cfg), "--",
                          sys.executable, client, "learn", "store.steampowered.com"], cwd=ROOT,
                         env=state, capture_output=True, text=True, timeout=600).stdout.strip().splitlines()[-1]
    via_decoy = subprocess.run([sys.executable, "-m", "bypassd.cli", "run", "--config", str(cfg), "--",
                                sys.executable, client, "check", "store.steampowered.com", pin], cwd=ROOT,
                               env=state, capture_output=True, text=True, timeout=600)
    assert via_decoy.returncode == 2 and "PIN MISMATCH" in via_decoy.stdout, via_decoy.stdout + via_decoy.stderr





def _has_external_ipv6():
    sys.path.insert(0, ROOT)
    from bypassd.cli import capabilities
    return capabilities().get("ipv6:external_reachable", False)


@pytest.mark.skipif(not _has_external_ipv6(),
                    reason="needs a global IPv6 route (see `python3 -m bypassd.cli selftest`)")
def test_real_internet_ipv6_through_proxy(state):
    """Real IPv6: an IPv6-only client connection is redirected, the original v6 destination recovered,
    and the flow passed through to the real IPv6 origin. Runs only on IPv6-capable machines."""
    r = bypass_run(state, ["curl", "-6", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                           "--max-time", "30", "https://ipv6.google.com/"])
    assert r.stdout.strip() == "200", r.stdout + r.stderr
    assert "passthrough" in r.stderr, r.stderr


def test_app_runs_as_the_real_user_not_root(state):
    """Apps refuse to run as root (Firefox, Chromium, Steam): the command must see the caller's uid."""
    r = bypass_run(state, ["id", "-u"])
    assert r.stdout.strip() == str(os.getuid()), r.stdout + r.stderr


@pytest.mark.skipif(os.environ.get("BYPASSD_TOR") != "1" or not shutil.which("tor"),
                    reason="set BYPASSD_TOR=1 and install tor")
def test_unlisted_blocked_site_is_auto_tunnelled(state, tmp_path):
    """A blocked site that is NOT in the list is detected (reset or interception) and sent through
    the tunnel automatically; Tor's own relay traffic is never rerouted."""
    torrc = tmp_path / "torrc"
    torrc.write_text(f"SocksPort 127.0.0.1:9050\nClientOnly 1\nLog notice file {tmp_path}/tor.log\n")
    cfg = tmp_path / "empty-list.json"
    cfg.write_text(json.dumps({"decoy_names": ["www.wikipedia.org"], "tunnel_socks5": "127.0.0.1:9050",
                               "rules": [{"suffix": "example.invalid", "mode": "auto"}]}))
    r = subprocess.run([sys.executable, "-m", "bypassd.cli", "run", "--config", str(cfg),
                        "--pre", f"tor -f {torrc} --DataDirectory {tmp_path}/tor-data >/dev/null 2>&1",
                        "--ready", f"grep -q 'Bootstrapped 100%' {tmp_path}/tor.log", "--",
                        "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "60",
                        "https://store.steampowered.com/"],
                       cwd=ROOT, env=state, capture_output=True, text=True, timeout=600)
    assert r.stdout.strip() == "200", r.stdout + r.stderr
    assert "store.steampowered.com:443 -> split" in r.stderr or \
        "store.steampowered.com:443 -> tunnel" in r.stderr, r.stderr
    assert "conn error: SocksError" not in r.stderr   # Tor's relays were not fed back into Tor
