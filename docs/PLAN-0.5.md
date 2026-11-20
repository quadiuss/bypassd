# bypass 0.5 plan: fast first connections, native game traffic, capture for every program

Status: Phase 1 and the Phase 2.1 test mode are implemented in 0.5.0 (see section 5); hop diagnostics in
0.5.1 (section 6); the rest is a proposal. Written 2026-11-20 from the Roblox logs of
2026-11-18/19 (saved by bypass in `~/.local/state/bypassd/runs/*/app-*.log`) and
measurements on IISc Wi-Fi.

## 1. What the evidence shows

### F1. New HTTPS connections are too slow for Roblox's 1.5 s limit (confirmed)
Roblox gives many HTTPS requests a **1.5 s connect timeout** (curl's connect phase includes
the TLS handshake). Its log has bursts of `Connection timed out after 1499 milliseconds`,
e.g. 30+ in 6 minutes on 2026-11-18.

In bypass, the first connection to a host runs the probe chain **one after another**: a full
verified test connection for direct, then tcp1, tls1, tlssni, head8, bytewise... each 0.3-1.3 s
on this network. Only then is the app's own connection made. A first contact therefore often
takes 2-5 s, far over 1.5 s. Slow strategies alone (bytewise_slow, ~1.3 s of pauses) also miss
it. Every server hop opens many new connections at once, so a hop hits this hardest.

### F2. After a server hop, the new game server sends nothing (confirmed symptom, cause open)
Both recorded hops (11-18 16:30, 11-19 10:08 UTC) look the same:
1. HTTPS part of the join works; new transport (RbxTransport) handshake completes;
2. RakNet (UDP) `Connection accepted from 128.116.47.33|55009`;
3. then **no packet at all** from the server: `QueueEmpty ... 601 frames`,
   `AckTimeout: Last Packet received time: 20003 ms`, `ID_CONNECTION_LOST` after 20 s.

Fresh joins (not hops) in the same sessions held for 15-30 minutes. Ports match on every join
(no NAT/port mismatch). Tests ruled out pasta dropping UDP bursts (0% loss up to 50 Mbit/s)
and pasta failing a port-reuse hop to a *different* server. Not yet tested: hop to the *same*
server IP on a new port (what Roblox does: 128.116.47.33:53490 -> :54931), and whether the
campus firewall does it. Game UDP passes through pasta (the namespace's userspace bridge);
bypass's proxy never touches it.

### F3. ~1 in 20 splits is reset at random (confirmed)
Measured 7/8-10/10 for head8. The retry (same strategy twice, then slower) hides it from the
app but adds time, which matters under F1.

### F4. DNS-sinkholed names cost time and log noise (confirmed, minor)
`metrics.roblox.com` and `ads.roblox.com` resolve to `0.0.0.0` / `::1` (your DNS filter). The
nft redirect still sends them to the proxy, which accepts and then closes: the app sees
`TLS connect error: unexpected eof` instead of an instant refusal.

### F5. The campus network itself is jittery (measured)
UDP round trip to a nearby server: median 80-175 ms, p95 230-530 ms, with or without pasta.
Part of "Roblox feels slow" is the network, which bypass cannot fix; the rest is F1.

### F6. Coverage gaps for "works for everything" (by design today)
| | Captured today | Not captured |
|---|---|---|
| Linux | TCP 443 of the program (namespace) | other TLS ports (8443, 5223, game launchers' custom ports), QUIC (rejected so apps fall back) |
| Windows | programs that honour a proxy flag, env vars or the Windows proxy setting | programs that ignore proxies, Microsoft Store apps, other ports |
| Both | hosts blocked by SNI inspection | hosts the network intercepts or blocks by address (Ubisoft DMX: campus certificate or silent close for every split) |

## 2. Plan

Ordered by impact on the problems you reported. Each step lists how it will be verified.

### Phase 1: every new connection in under ~1 RTT (fixes F1, F3, F4; most of the hop and speed issues)
1. **Race instead of probe.** On first contact, send the app's *own* ClientHello on several
   connections at once, staggered ~100 ms (direct, head8, tls1, bytewise), like "happy
   eyeballs". The first one that gets a real ServerHello carries the app's session; the others
   are closed. Certificate checks stay with the app (its handshake is end to end). Remember
   the winner per host *and per IP*.
   Verify: fake-DPI test asserting first contact < 1.5 s; live Roblox burst of 30 hosts.
2. **Remember verdicts per network for days**, keyed by network identity (gateway + Wi-Fi
   name), re-checked in the background instead of expiring. Home Wi-Fi and campus Wi-Fi get
   separate answers.
3. **Pre-warm at launch.** Before starting an app, race-test the hosts it used last time
   (from the verdict store), in the background, so its first requests hit a warm cache.
4. **Fast refusal for sinkholed addresses.** nft rule: destinations 0.0.0.0/8, 127.0.0.0/8,
   ::1 are not redirected, so the app gets an instant "connection refused".
5. **Learn reset rates.** Track success/failure per (host, strategy); prefer the strategy with
   the best success x speed instead of "first that worked once".
6. **Proxy engine.** Replace thread-per-connection Python copying with an event loop and
   `os.splice` (zero-copy) on Linux; cap memory; per-connection timing in the log
   (`connect 0.31s via head8`).

### Phase 2: native networking on Linux (fixes F2 if pasta is the cause; general speed-up)
1. **Diagnose F2 first (needs you, 10 minutes):** a new `bypass --host-net <program>` mode
   runs the program on the normal network (no namespace, no pasta) with `HTTPS_PROXY` pointing
   at the same proxy. Roblox's curl honours that variable, so Roblox HTTPS is still bypassed
   while game UDP goes out natively. If hops work in this mode, pasta is the cause; if not,
   the campus firewall is.
2. **New default "cgroup" capture (one-time `sudo bypass setup-system`).** The program runs in
   its own systemd scope (a cgroup). One root nftables rule, installed once, redirects only that
   cgroup's outgoing TCP (443 and any extra ports you list) to *your* proxy. Everything else,
   including all game UDP, uses the normal network stack: no pasta, native speed, and it works
   for every program, proxy-aware or not. After setup, no root is needed per run.
   The namespace mode stays as the no-root fallback (and for systems without cgroup v2).
3. **More ports.** Capture TLS on any port the user lists per app (`bypass add-app ... --ports
   443,8443,5223`), not just 443. The proxy already detects TLS from the first bytes.

### Phase 3: capture on Windows for programs that ignore proxies (fixes F6 on Windows)
1. **Packet mode with WinDivert** (admin, signed driver, the method GoodbyeDPI and zapret use).
   Instead of a proxy, bypass rewrites the first outgoing TLS packet of a connection into
   split pieces at the packet level, for chosen programs (filtered by process) or system-wide.
   No proxy settings needed, so Roblox, Ubisoft Connect's other services, launchers and Store
   apps are all covered. Ships `WinDivert.dll`/`.sys` (LGPL, signed) in the bundle.
2. The current proxy modes stay as the no-admin fallback.

### Phase 4: hosts no split can reach (F6, e.g. Ubisoft DMX)
1. **Tunnel only those hosts, automatically.** When every strategy fails, use a tunnel tier
   for that host alone. Options, in order of preference for a student group:
   - a private relay: one student's always-on machine off campus (SSH or WireGuard), shared
     among friends;
   - Tor with built-in bridges (Snowflake/obfs4), since plain Tor is blocked here
     (note: Cloudflare-fronted and some game services refuse Tor);
   - Cloudflare WARP (WireGuard-based) if it is reachable from campus.
2. Game traffic stays direct; only the failing hosts are tunnelled.

### Phase 5: diagnostics and tests
1. `bypass report`: one folder with the proxy log, the app's own logs, timings and a summary
   ("12 connections over 1.5 s", "UDP game connection lost after hop at 15:38:41").
2. Regression tests: first-contact time against the fake DPI; sinkhole refusal; race
   correctness (one winner, others closed, certificate errors surfaced to the app); UDP hop test
   for the namespace through pasta's host-loopback mapping.

## 3. What needs you
- Phase 2.1: one Roblox session with `bypass --host-net sober` and a few portal hops.
- Phase 2.2: `sudo` once on each Linux PC to install the cgroup rule.
- Phase 3: Windows admin rights once (driver) for packet mode.
- Phase 4: a decision on which relay to use, if any.

## 4. Suggested order
Phase 1 (1-6) and Phase 2.1 first: they need no extra rights and should fix most of the hop
and speed problems. Then Phase 2.2 (Linux) and Phase 3 (Windows) for full "every program"
coverage, then Phase 4.

## 5. Phase 1 results (0.5.0)

Implemented: the race (bypassd/race.py), per-network memory for 7 days with two-strike
forgetting, sibling hints (a new *.roblox.com site starts with the method its siblings use),
pre-warming that yields to the app, instant refusal for DNS-sinkholed addresses, shared
certificate context, per-connection timing in the log (`-> split (raced head8, 0.33s)`), and
`bypass --host-net` (Phase 2.1).

Not done, on purpose: zero-copy splicing (1.6). Measured earlier: transfer speed through the
proxy equals a direct connection, so copying is not the bottleneck.

Found and fixed on the way: the host-side dialer's Unix socket lived in the state folder; a
long path (over 108 bytes) silently disabled it and every split fell back to the slow ones.
It now lives in $XDG_RUNTIME_DIR.

Measured inside the real private network, 21 Roblox/Steam/Krunker sites at once, each with
Roblox's 1.5 s connect limit (curl --connect-timeout 1.5):

| | first time ever (cold) | methods remembered |
|---|---|---|
| 0.4 | 2/21 | 21/21, 20/21 |
| 0.5 | 15-21/21 over 3 rounds | 21/21 in 6 of 6 rounds |

Single new sites connect in 0.21-0.36 s (were 2-5 s). Many cold splits at once are slower
(~1.5 s) because the network's inspection delays parallel split flows; memory, sibling hints
and pre-warming keep that case rare.

Still open: F2 (game UDP silent after a hop). Phase 1 does not touch UDP. Next step: one
Roblox session with `bypass --host-net sober` and a few portal hops.

## 6. F2 re-examined (0.5.1, 2026-11-20 evening)

- `bypass --host-net sober`: 2 of 2 hops held. The default namespace on 0.5.0 also held 6 of 6
  hops the same day (run 20261120-201043: 5 hops, one to 128.116.47.33; plus one in a later
  session). All recorded failures are from 0.3/0.4 runs (about 5 of 11 hops). So host-net
  working does not prove pasta is the cause; F2 is not reproduced on 0.5.0 and its cause is open.
- pasta 2026_10_02 was tested against every hop pattern seen: same server IP on a new port,
  back to the old port, a new local port each join, a server streaming after the hop
  (499/500 delivered), ICMP errors, concurrent TCP load. All worked. Two real pasta limits were
  found, neither matching "accepted, then silence": (a) a host process already using the app's
  local UDP port makes pasta drop the whole flow (the handshake would fail too); (b) replies
  from a different source port are dropped when the app's local port is 32768-60999.
- Phase 2.2 (cgroup capture) was checked for feasibility without root and works (redirect,
  original destination, v4/v6, proxy not redirected). Two design constraints: the root rule
  stores the cgroup id at load time, so a recreated slice silently stops matching (needs a
  persistent slice, reload at login and a per-launch canary); `flatpak run` always moves the app
  to its own scope, so bypass must move its processes back. It is now an opt-in for native UDP
  and speed, not the F2 fix, and is not built yet.

0.5.1 adds the diagnostics to settle F2 if it comes back:
- pasta always logs warnings to `<run>/pasta.log` (capped at 1 MiB).
- `bypass --debug-net ...` logs every pasta flow (capped at 32 MiB); pasta's messages are kept off
  the terminal.
- After a Roblox run, bypass prints how many game servers were joined and whether any
  connection was lost (also saved as `<run>/hops.txt`), and for a lost one whether pasta
  dropped packets or the packets stopped upstream. `--host-net` runs keep Sober's log too.
