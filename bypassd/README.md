# The engine

Technical reference. To use it, read [../USAGE.md](../USAGE.md); for the ideas behind it,
[../docs/HOW-FILTERING-WORKS.md](../docs/HOW-FILTERING-WORKS.md).

Each connection to a site takes one of these paths, and the log names it:

| Log | What happens | When |
|---|---|---|
| `passthrough` | Bytes go to the site unchanged | The site works directly, is excluded or local, or no method passed the check |
| `split` | The ClientHello is sent in pieces, the rest unchanged | Direct failed the certificate check and a split passed it |
| `decoy` | TLS ends locally with a certificate from the local CA; a second, fully checked connection goes to the site without naming it | Fallback on Linux; on Windows only for sites added with `--relay` |
| `tunnel` | Bytes go to a SOCKS5 endpoint | `--tor`, or `tunnel_socks5` is set |
| `unreachable` | Refused, with the reason | The server doesn't answer at all |

## Files

| File | Role |
|---|---|
| `proxy.py`, `frontproxy.py` | Relay loop and routing; the HTTP/SOCKS5 front used on Windows |
| `race.py`, `probe.py`, `sni.py` | Competing handshakes, split strategies, ClientHello parsing |
| `policy.py`, `netid.py` | Remembered results, kept apart per network |
| `diagnose.py` | `bypass diagnose` |
| `exclusions.py` | Sites and programs left alone |
| `ca.py`, `x509lite.py`, `winrelay.py` | The name-constrained local CA |
| `cli.py`, `winlaunch.py`, `wintcp.py` | Commands; launching, the proxy setting and socket owners on Windows |

## Config

`~/.config/bypassd/config.json`, on Windows `%APPDATA%\bypassd\config.json`. Usually changed with
`bypass block`, `unblock` and `exclude`.

```json
{
  "rules": [{"suffix": "example.com", "mode": "auto"}],
  "exclude": {"sites": ["portal.example.edu"], "apps": [{"exe": "app.exe", "name": "App"}]},
  "tunnel_socks5": null
}
```

A rule covers the site and its subdomains. `auto` tries the methods; `passthrough`, `split`, `decoy`
or `tunnel` fixes one. Sites without a rule are checked once and handled the same way.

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

## Known limits

- A client that pins keys refuses the `decoy` path. The other paths carry its own TLS session.
- Snap and some sandboxed apps don't see the CA mounts; only `decoy` needs them.
- UDP and QUIC are not intercepted. `block_udp443` makes clients fall back to TCP (Linux).

What was tested with which client: [COVERAGE.md](COVERAGE.md).
