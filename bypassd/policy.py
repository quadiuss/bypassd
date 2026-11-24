"""Per-host decision. Tries the cheapest method that works, verifies it, and remembers the answer.

Chain for a host that the network blocks (in order, first verified method wins):
  1. passthrough   the real connection works (no interception at all)
  2. split         the same connection, with the ClientHello sent in pieces
  3. decoy         a local relay with a harmless SNI (fast, local)
  4. desync tier   a local DPI-desync SOCKS5 proxy, e.g. your ciadpi/byedpi (no third party)
  5. tor tier      a private Tor exit (slow, but reaches hosts that refuse the others)
  6. unreachable
"""
import json
import sys
import threading
from dataclasses import dataclass

from . import hostdial, netid
from .probe import SPLIT_STRATEGIES, Cache, direct_status, http_ok, http_ok_socks, relay_ok, v4_addresses, verified_http

_LOCKS = {}
_LOCKS_GUARD = threading.Lock()


@dataclass
class Decision:
    mode: str                 # passthrough | split | decoy | tunnel | unreachable
    ip: str | None = None     # upstream IP to dial (decoy mode)
    decoy: str | None = None  # SNI to present upstream (decoy mode)
    reason: str = ""
    via: str | None = None    # tunnel tier name ("desync" or "tor"), or split strategy ("tcp1", ...)


DEFAULTS = {
    "decoy_names": ["www.wikipedia.org", "www.apple.com", "www.akamai.com"],
    "desync_socks5": None,       # local DPI-desync SOCKS5 (e.g. ciadpi), host:port
    "tunnel_socks5": None,       # Tor SOCKS5 exit, host:port
    "probe_path": "/",
    "verdict_ttl": 600,
    "rules": [],                 # [{"suffix": "...", "mode": "auto|passthrough|split|decoy|tunnel"}]
}


def load_config(path):
    cfg = dict(DEFAULTS)
    if path:
        with open(path) as fh:
            cfg.update(json.load(fh))
    return cfg


def match_rule(cfg, host):
    h = (host or "").lower().rstrip(".")
    best = None
    for r in cfg["rules"]:
        s = r["suffix"].lower().lstrip(".")
        if h == s or h.endswith("." + s):
            if best is None or len(s) > len(best["suffix"]):
                best = r
    return best


def tiers(cfg):
    """Available tunnel tiers, in the order they are tried."""
    out = []
    if cfg.get("desync_socks5"):
        out.append(("desync", cfg["desync_socks5"]))
    if cfg.get("tunnel_socks5"):
        out.append(("tor", cfg["tunnel_socks5"]))
    return out


def _path_open(ip, host, path, strategy):
    """Default split probe: verified TLS with the given split, and any HTTP status back."""
    return verified_http(ip, host, path, strategy, any_status=True)


def decoy_candidates(cfg, explicit=False):
    """Names the relay may ask for instead of the real one; None = no name at all (some
    networks intercept by name in any letter case but let a nameless handshake through)."""
    names = list(cfg.get("decoy_names") or [])
    relay = cfg.get("relay", True)
    if relay is False:
        return []
    if relay == "rules":                            # Windows: only sites added as relay sites
        return [*names, None] if explicit else []
    if not names:                                   # an empty list has always meant "no relay"
        return []
    return [*names, None]


class Policy:
    def __init__(self, cfg, cache_path, probe=relay_ok, addresses=v4_addresses,
                 direct_probe=direct_status, socks_probe=http_ok_socks, split_probe=_path_open):
        self.cfg = cfg
        self.cache = Cache(cache_path, ttl=cfg["verdict_ttl"])
        self.probe = probe               # decoy candidates (injectable for tests)
        self.addresses = addresses
        self.direct_probe = direct_probe
        self.socks_probe = socks_probe
        self.split_probe = split_probe   # (ip, host, path, strategy) -> bool, verified TLS + HTTP
        self._fails = {}

    # ------------------------------------------------------------------ decisions

    def decide(self, host, dst_ip, port=443):
        rule = match_rule(self.cfg, host)
        if rule is None:
            return Decision("passthrough", reason="no rule: not intercepted")
        mode = rule["mode"]
        if mode != "auto":
            return self._explicit(mode, host, dst_ip)
        return self._auto(host, dst_ip, port, rule.get("probe_path", self.cfg["probe_path"]))

    def decide_unlisted_blocked(self, host, dst_ip, port=443):
        """A host that is not in the list but whose direct connection was blocked or intercepted."""
        return self._auto(host, dst_ip, port, self.cfg["probe_path"])

    def _auto(self, host, dst_ip, port, path):
        key = f"{host}:{port}"
        hit = self.cache.get(key)
        if hit and hit["mode"] == "pinned":
            # The app rejects the relay's certificate: decoy can never work for it. Use a tunnel tier.
            d = self._tunnel_only(host, path)
            self.cache.put(key, {"mode": d.mode, "ip": None, "decoy": None, "reason": d.reason,
                                 "via": d.via}, ttl=self.cfg.get("pin_tunnel_ttl", 86400)
                           if d.mode == "tunnel" else 60)
            return d
        if hit and hit["mode"] == "split" and hit.get("dial") != _dial_tag():
            hit = None   # chosen over the other dialing path: the cheapest strategy differs there
        if hit:
            if hit["mode"] == "unreachable":
                return Decision("unreachable", reason="cached: " + hit.get("reason", ""))
            return Decision(hit["mode"], hit.get("ip"), hit.get("decoy"), hit.get("reason", "cached"),
                            hit.get("via"))
        d = self._probe_chain(host, dst_ip, port, path)
        value = {"mode": d.mode, "ip": d.ip, "decoy": d.decoy, "reason": d.reason, "via": d.via,
                 "dial": _dial_tag()}
        # Negative verdicts are short-lived: apps retry hard, so re-probing costs seconds each time.
        # A working split or direct path rarely changes; probing it again costs seconds.
        ttl = 60 if d.mode == "unreachable" else (3600 if d.mode in ("split", "passthrough") else None)
        self.cache.put(key, value, ttl=ttl)
        return d

    def _probe_chain(self, host, dst_ip, port, path):
        # 1. The direct connection, verified: the real server with its real certificate.
        if self.split_probe(dst_ip, host, path, "plain"):
            return Decision("passthrough", reason="direct connection works")
        # (split_probe answers "is the path open": a verified session and any HTTP status)
        # 2. The same server, with the ClientHello split so the network's inspection misses it.
        #    Traffic stays end to end with the real certificate: fastest, and no trust changes.
        candidates = self.addresses(host, dst_ip)[:3]
        for strategy in SPLIT_STRATEGIES[1:]:
            for ip in candidates:
                if self.split_probe(ip, host, path, strategy):
                    return Decision("split", ip, None, f"blocked directly; split ({strategy}) works",
                                    via=strategy)
        # 3. A local relay with a harmless SNI (our certificate; apps must trust the local CA).
        for ip in self.addresses(host, dst_ip):
            for name in decoy_candidates(self.cfg):
                if self.probe(ip, port, name, host, path):
                    return Decision("decoy", ip, name, "blocked; decoy accepted")
        # 4. Tunnel tiers: a local desync SOCKS5 (optional), then Tor.
        for name, socks in tiers(self.cfg):
            if self.socks_probe(socks, host, path):
                return Decision("tunnel", via=name, reason=f"blocked; {name} works")
        if tiers(self.cfg):
            return Decision("unreachable", reason="blocked; no method reached it (tried direct, split, decoy, tunnels)")
        return Decision("unreachable", reason="blocked; no direct, split or decoy method works and no tunnel is configured")

    def _tunnel_only(self, host, path):
        for name, socks in tiers(self.cfg):
            if self.socks_probe(socks, host, path):
                return Decision("tunnel", via=name, reason=f"app rejects the relay; {name} works")
        return Decision("unreachable", reason="app rejects the relay and no tunnel tier reached it")

    def _explicit(self, mode, host, dst_ip):
        if mode == "passthrough":
            return Decision("passthrough", reason="rule")
        if mode == "decoy":
            for ip in self.addresses(host, dst_ip):
                for name in decoy_candidates(self.cfg, explicit=True):
                    if self.probe(ip, 443, name, host, self.cfg["probe_path"]):
                        return Decision("decoy", ip, name, "rule")
            return Decision("unreachable", reason="rule=decoy but no decoy candidate works")
        if mode == "split":
            # Always send the ClientHello split (no probing): for sites known to need it, and
            # for testing the split path on networks that block nothing.
            return Decision("split", dst_ip, None, "rule", via=self.cfg.get("split_strategy", "head8"))
        if mode == "tunnel":
            t = tiers(self.cfg)
            if not t:
                return Decision("unreachable", reason="rule=tunnel but no tunnel is configured")
            return Decision("tunnel", via=t[0][0], reason="rule")
        return Decision("unreachable", reason=f"unknown mode {mode}")

    # ------------------------------------------------------------------ unlisted hosts

    def check_direct(self, host, ip, port=443):
        """Verify a direct connection to an unlisted host once (cached). Returns ok|blocked|intercepted."""
        key = f"direct:{host}:{port}"
        hit = self.cache.get(key)
        if hit:
            return hit["mode"]
        with _lock_for(key):
            hit = self.cache.get(key)
            if hit:
                return hit["mode"]
            status = self.direct_probe(ip, port, host)
            self.cache.put(key, {"mode": status, "ip": None, "decoy": None, "reason": "direct check"},
                           ttl=3600 if status == "ok" else self.cfg.get("learned_ttl", 21600))
            return status

    def remember_split(self, host, port, ip, strategy):
        """A connection needed a later strategy than the cached one: use that from now on."""
        self.cache.put(f"{host}:{port}", {"mode": "split", "ip": ip, "decoy": None,
                                          "reason": f"blocked directly; split ({strategy}) works",
                                          "via": strategy, "dial": _dial_tag()}, ttl=3600)

    # ------------------------------------------------------------------ raced verdicts (per network)

    KNOWN_TTL = 7 * 86400

    def _nk(self, host, port):
        return f"{netid.current()}|{host}:{port}"

    def known(self, host, port=443):
        """The method that worked for this site on this network, or None.
        {"mode": "passthrough"|"split", "via": strategy, "ip": ..., "at": epoch seconds}"""
        hit = self.cache.get(self._nk(host, port))
        return hit if hit and hit.get("mode") in ("passthrough", "split") else None

    def sibling_hint(self, host, port=443, ip=None):
        """A method that worked on this network for a site in the same domain (or on the same
        IP): a good first guess for a new site, so its race can start with one method instead
        of all of them. Most common method wins."""
        here = netid.current() + "|"
        labels = host.split(".")
        family = ".".join(labels[-2:]) if len(labels) >= 2 else host
        counts = {}
        for key, entry in list(self.cache.data.items()):
            if not key.startswith(here) or not key.endswith(f":{port}"):
                continue
            other = key[len(here):].rsplit(":", 1)[0]
            v = entry.get("v") or {}
            if v.get("mode") not in ("passthrough", "split"):
                continue
            if other.endswith("." + family) or other == family or (ip and v.get("ip") == ip):
                counts[v["via"]] = counts.get(v["via"], 0) + 1
        return max(counts, key=counts.get) if counts else None

    def learn(self, host, port, strategy, ip, elapsed=None):
        mode = "passthrough" if strategy == "plain" else "split"
        import time as _t
        self.cache.put(self._nk(host, port), {"mode": mode, "via": strategy, "ip": ip,
                                              "at": _t.time(), "raced": elapsed},
                       ttl=self.cfg.get("known_ttl", self.KNOWN_TTL))
        self._fails.pop((host, port), None)

    def unlearn(self, host, port=443):
        self.cache.delete(self._nk(host, port))

    def failed(self, host, port=443):
        """The known method failed for one connection. After two in a row, forget it so the
        next connection races again (one random reset is normal on some networks)."""
        n = self._fails.get((host, port), 0) + 1
        self._fails[(host, port)] = n
        if n >= 2:
            self.unlearn(host, port)
            self._fails.pop((host, port), None)
            return True
        return False

    def known_hosts_elsewhere(self, limit=80):
        """Sites learned on other networks (or long ago) but not on this one: worth pre-warming."""
        here = netid.current() + "|"
        mine, other = set(), []
        for key in list(self.cache.data):
            if "|" not in key:
                continue
            net, hostport = key.split("|", 1)
            if net + "|" == here:
                mine.add(hostport)
            elif hostport.endswith(":443"):
                other.append(hostport)
        out = []
        for hp in other:
            if hp not in mine and hp not in out:
                out.append(hp)
        return [hp.rsplit(":", 1)[0] for hp in out[:limit]]

    def fallback(self, host, ip, port=443):
        """No direct or split method worked: try the local relay (decoy) and tunnel tiers."""
        for cand in self.addresses(host, ip):
            for name in decoy_candidates(self.cfg):
                if self.probe(cand, port, name, host, self.cfg["probe_path"]):
                    return Decision("decoy", cand, name, "blocked; decoy accepted")
        for name, socks in tiers(self.cfg):
            if self.socks_probe(socks, host, self.cfg["probe_path"]):
                return Decision("tunnel", via=name, reason=f"blocked; {name} works")
        return Decision("unreachable", reason="no direct, split, relay or tunnel method reached it")

    def forget(self, host, port=443):
        """Drop a cached verdict so the next connection re-probes."""
        self.cache.delete(f"{host}:{port}")

    # ------------------------------------------------------------------ learned facts

    def mark_untrusted(self, host, port=443):
        """The app rejected the relay's certificate during the handshake (CA not trusted there)."""
        if not tiers(self.cfg):
            return False
        self.cache.put(f"{host}:{port}", {"mode": "pinned", "ip": None, "decoy": None,
                                          "reason": "app does not trust the bypass certificate"}, ttl=600)
        return True

    def mark_pin_suspect(self, host, port=443):
        """A decoy session completed the handshake but the client sent no request and closed:
        the signature of a client that rejected the relay's key (pinning). Use a tunnel tier."""
        if not tiers(self.cfg) or not self.cfg.get("auto_pin_tunnel", True):
            return False
        self.cache.put(f"{host}:{port}", {"mode": "pinned", "ip": None, "decoy": None,
                                          "reason": "decoy handshake then no request (pinning?)"},
                       ttl=self.cfg.get("pin_tunnel_ttl", 86400))
        return True


def _dial_tag():
    # "host": split pieces leave this machine as written (host dialer, or no namespace at all,
    # as on Windows). "ns": they pass through the namespace bridge, which merges them.
    return "host" if hostdial.available() or sys.platform == "win32" else "ns"


def _lock_for(key):
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.Lock())
