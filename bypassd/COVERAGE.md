# Coverage: what bypassd has been tested against

Reproduce the client matrix: `tests/clients/run_matrix.sh [host]`.
Target used: `store.steampowered.com` (filtered on the test network; the decoy path
is used). Each client makes one HTTPS request through `bypass run`.

| Client / TLS stack | Trust mechanism | Result |
|---|---|---|
| curl (OpenSSL) | `CURL_CA_BUNDLE` env + system path mounts | 200 |
| wget (GnuTLS) | system CA path mounts (no flags) | OK |
| Python urllib (OpenSSL) | `SSL_CERT_FILE` env | 200 |
| Python requests | `REQUESTS_CA_BUNDLE` env | 200 |
| Node.js (OpenSSL) | `NODE_EXTRA_CA_CERTS` env | 200 |
| Go (crypto/x509) | `SSL_CERT_FILE` env | 200 |
| Ruby Net::HTTP | `SSL_CERT_FILE` env | 200 |
| Java (JDK HttpClient) | `JAVA_TOOL_OPTIONS` truststore copy | 200 |
| git (libcurl) | `GIT_SSL_CAINFO` env | TLS ok, then protocol error (not a TLS error) |
| w3m (OpenSSL) | system CA path mounts | page rendered |
| Firefox (NSS, decoy) | `bypass nss-trust <profile>` (explicit, per profile) | full store page rendered headless (screenshot); some images are placeholders because their edges reject the decoy |
| Helium (Chromium family, NSS) | `bypass nss-trust $HOME/.pki/nssdb` | with the CA and Steam hosts on tunnel: full styled store page; without the CA: `certificate unknown` |
| Pinned-key client (synthetic) | decoy → PIN MISMATCH; tunnel → 200 | demonstrates that decoy breaks pinning and tunnel does not |
| UDP/443 silent loss (tc netem, simulated black hole) | `curl --http3` falls back in ~0.9 s; `--http3-only` fails after ~10.6 s | |
| IPv6 (local origin on the namespace loopback) | passthrough, original v6 address recovered, reply returned | local only; no external IPv6 |
| Sober (Flatpak, Vulkan game client) | tunnel mode via Tor; sandbox env via `--env` | login + session heartbeats (~9 min) |
| Perl LWP | not installed here (no HTTPS module) | not tested |

## Not covered

- **Pinned keys in general.** Shown with one synthetic pinned client. Detection is
  a heuristic: a decoy session that completes the handshake and then receives no
  request from the client marks the host as tunnel for 24 h (`pin_tunnel_ttl`).
  Requires `tunnel_socks5`. False positives are possible for clients that
  close idle connections; set `"auto_pin_tunnel": false` to disable. Pinning
  that is checked before the handshake completes is not seen by this heuristic.
- **IPv6 over the real internet.** Tested only against a local v6 origin. This
  network has no working external IPv6.
- **Chromium-family browsers beyond Helium** (Chrome itself, Edge, Brave) and
  Firefox's own behaviour on every site: the same mechanisms apply, not each tested.
- **Apps with their own bundled CA file** (need an overlay; app-specific).
- **Java/.NET/Electron/other runtimes** beyond the ones above.
- **Anything not listed.** Coverage is the list above, not "all software." No
  finite list can verify "all software"; it is an open-ended claim.

## Closing the gaps on another machine

1. `python3 -m bypassd.cli selftest` reports what the machine can verify.
2. Real-internet IPv6 needs `ipv6:global_address` and `ipv6:external_reachable`.
   Then `BYPASSD_INTEGRATION=1 python3 -m pytest tests/ -k real_internet_ipv6`
   runs the IPv6 test (`curl -6` through the proxy to `ipv6.google.com`).
3. To add software to the matrix: write a probe under `tests/clients/`, add a
   line to `tests/clients/run_matrix.sh`, and record the result here.
