# bypassd

**Just want to use it? Read [../USAGE.md](../USAGE.md).** This file is the technical reference.

Generic SNI-filter bypass for any command. It runs the command in a rootless
network namespace (`pasta` + `nft`), intercepts outbound TLS on port 443, and
picks a per-host mode at runtime:

| mode | what happens | when it is chosen |
|---|---|---|
| `passthrough` | bytes go to the origin unchanged | real SNI works, or no rule matches |
| `decoy` | TLS is terminated locally with a leaf signed by a local CA, then re-dialed to the origin's edge IP with a decoy SNI (e.g. `www.wikipedia.org`) | real SNI is reset and an edge accepts a decoy AND answers 2xx/3xx for the real Host |
| `tunnel` | bytes go to a SOCKS5 endpoint you configure | no decoy works, and `tunnel_socks5` is set |
| `unreachable` | connection is refused, with the reason logged | nothing works and no tunnel is configured |

Nothing app-specific is in the engine. Apps are covered by rules (host
suffixes) and by the trust hooks in `bypass run`.

## Commands

```bash
python3 -m bypassd.cli init                       # create the constrained CA + bundle
python3 -m bypassd.cli probe store.steampowered.com api.steampowered.com
python3 -m bypassd.cli run -- curl https://store.steampowered.com/
python3 -m bypassd.cli run --config my.json -- python3 app.py
```

State lives in `$BYPASSD_STATE` (default `~/.local/state/bypassd`): the CA,
leaf certs, the trust bundle, and the verdict cache.

## Config (`etc/bypassd.json`)

```json
{
  "decoy_names": ["www.wikipedia.org", "www.apple.com", "www.akamai.com"],
  "tunnel_socks5": "127.0.0.1:1080",
  "system_trust": true,
  "block_udp443": false,
  "probe_path": "/",
  "verdict_ttl": 600,
  "rules": [
    {"suffix": "steampowered.com", "mode": "auto"},
    {"suffix": "roblox.com", "mode": "auto", "probe_path": "/v2/settings/application/GoogleAndroidApp"}
  ]
}
```

- `rules` decide which hosts are handled. Unmatched hosts are never intercepted.
- `mode: auto` runs the probes; an explicit `passthrough`, `decoy`, or `tunnel` skips them.
- `probe_path` can be set per rule. A probe that answers 403 on `/` may still
  be fine on the real path.
- The CA's name constraints are the rule suffixes. Changing rules means
  re-running `init` in a fresh state dir.

## Trust: how each client learns the bypass CA

`bypass run` exports `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`,
`GIT_SSL_CAINFO`, `PIP_CERT`, and `NODE_EXTRA_CA_CERTS`.

| client stack | covered by | verified |
|---|---|---|
| OpenSSL (curl, Python `ssl`/urllib, most C tools) | env vars above | yes (curl, Python urllib) |
| GnuTLS (wget, many GNOME apps) | system-path bind mounts inside the namespace (`system_trust`, on by default) | yes: wget with no trust flags → OK |
| NSS (Firefox, Thunderbird; Chromium on Linux) | `bypass nss-trust <profile>` imports the CA into that profile's cert9.db. Explicit: it writes to the profile you name. Test: a Firefox profile with the CA made the decoy edge load with no `unknown CA` alerts, and an empty profile produced them. A full page render was not completed in headless mode. |
| Flatpak apps (e.g. Sober) | their own sandbox, so the host-namespace mounts do not reach them | no; needs per-app overlay/env |
| Apps with their own bundled CA file | an overlay of that file (app-specific) | not generalized |
| Apps that pin keys or certs | not solvable by a decoy relay; the proxy switches the host to `tunnel` for 24 h when a decoy session gets no request after the handshake (`auto_pin_tunnel`, heuristic) | tested with a synthetic pinned client: decoy fails, auto-switch then tunnel → 200 |

## What has been verified

`python3 -m pytest tests/` runs 21 unit tests (SNI parsing against real TLS
ClientHellos, SOCKS5 protocol, policy decisions, probe logic, CA name
constraints) and, with `BYPASSD_INTEGRATION=1`, 7 end-to-end tests:

- curl and Python TLS to `store.steampowered.com` via `decoy` → 200
- wget (GnuTLS) to the same host via `decoy`, with NO trust flags → OK (system CA paths bind-mounted)
- QUIC: with `block_udp443`, `curl --http3-only` fails and `curl --http3` falls back to HTTP/2 over TCP → 200
- an unfiltered host passes through unchanged → 200
- `api.steampowered.com` is reported `unreachable` (no tunnel configured) and fails
- `tunnel` through a **private Tor client** (real exit): `api.steampowered.com` → 200
- the `tunnel` path through a local SOCKS5 test server (protocol check)
- Sober through Tor-tunnelled Roblox hosts: login and session heartbeats (manual run, not in CI)

## Options added during the Sober work

- `--pre CMD` (repeatable): start a background service in the namespace first (e.g. Tor).
- `--ready SHELL_COND`: wait up to 180 s for a condition before CMD starts (e.g. Tor bootstrapped).
- `system_trust` (default on): bind-mount the bundle over system CA paths in the namespace.
- `block_udp443`: reject UDP/443 so clients fall back to TCP.
- Flatpak commands: trust is passed with `--env` and a bundle copy in the app's config dir, because host env vars point at paths the sandbox cannot read.

Bugs found and fixed on the way (each has a test or a repro):
- Trust env vars leaked into Flatpak sandboxes, which then failed with `error adding trust anchors`.
- A direct connection to the proxy's own port was passed through to itself, which spawned thousands of self-connections.
- Application data that arrived with the client's TLS Finished was never forwarded, so the first request to a host failed roughly one time in three.

See [COVERAGE.md](COVERAGE.md) for the client matrix and the explicit gaps.

## Known limits

1. **Hosts whose edges reject every decoy** (e.g. `api.steampowered.com`) need
   `tunnel`. You supply the SOCKS5 exit. bypassd does not provide one. I tested
   the tunnel code path only against a local SOCKS5 server, which reaches the
   origin directly, so there is no evidence yet of a working bypass through a
   real exit.
2. **Roblox / Sober works only through `tunnel` (Tor, tested), not `decoy`.**
   With Roblox hosts routed to a Tor exit, Sober reaches login and sustains
   session heartbeats for ~9 minutes. Latency is high: some 5 s HTTP timeouts
   occur, and the realtime websocket dropped when the run ended. Decoy mode
   still fails for Roblox, and that cause is unexplained (pinning not
   confirmed; see `../SPIKE-netns.md`). Tunnel mode avoids the question, because
   it passes the real TLS session through unmodified.
3. **Trust is per mechanism, not automatic.** Host-path mounts do not reach a
   Flatpak sandbox (env vars are passed with `--env` for Flatpak instead). NSS
   profiles need `bypass nss-trust <profile>` run once per profile. Apps with a
   bundled CA file need an overlay of that file, which is app-specific.
4. **IPv6** is only partly covered. When a destination is IPv6 and the name
   is known, the proxy dials the name's IPv4 address, because this network has
   no working IPv6. Original-destination recovery for IPv6 was observed in one
   real curl run, but it is not deterministic here, so there is no IPv6 test.
   Apps that resolve only AAAA records are not supported.
5. **UDP and QUIC** are not intercepted. With `block_udp443`, UDP/443 is blocked
   inside the namespace. Measured: both `reject` and `drop` make `sendto` fail
   immediately with `EPERM`, in the output hook and in postrouting. So the sending
   app sees an error, not a timeout. A remote network that silently black-holes
   UDP/443 cannot be reproduced locally, so clients that wait for a timeout are
   untested.
6. Probing adds latency on the first connection to each host. Verdicts are
   cached for `verdict_ttl` seconds.

## Acceptable use

This tool circumvents a network's filtering. Check your network's acceptable-use
policy before using it on a managed network.
