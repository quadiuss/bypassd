# bypass 0.6 plan: Windows coverage, Steam games, Ubisoft

Status: Phase 1 items 1-6 and Phase 4a are implemented in 0.6.0 (see section 6); item 7 (URL handler) waits for its gate; the rest is a proposal, revised after review. Written 2026-11-20. It is based on three investigations: an audit of the Windows code and CI, a design for packet capture on Windows, and Linux cgroup capture tested with the real Steam launch wrapper. It also uses live probes run from a Linux PC on the campus network. A fourth investigation dedicated to probing Ubisoft was stopped before it finished; the Ubisoft facts below come from the Windows audit's own probes (openssl with upper- and lower-case SNI from campus). **Nothing here has run on a Windows PC on campus.** For that reason, every phase after Phase 1 depends on what the first campus report shows.

## 1. Evidence

Each item is tagged with how solid it is: measured, code-read, inferred or unknown.

- **E1. Ubisoft DMX (measured, plus one hypothesis).**
  - `dmx.upc.ubisoft.com` (203.132.25.4 and 203.132.26.94) fails every built-in split. `tls1` gets the campus `login.iisc.ac.in` certificate. The others get a reset or a silent close. All 11 byedpi desync variants also failed.
  - **The SNI filter is case-sensitive.** With SNI `DMX.UPC.UBISOFT.COM` the real certificate came back 3 out of 3 times. The same worked for Steam store, Roblox, steamserver and `user.auth.xboxlive.com`.
  - DMX also returns the real certificate when the ClientHello has no SNI (TLS 1.2).
  - The SNI is part of the TLS transcript. Only a relay that ends the app's TLS and opens its own connection can change it. On Windows that relay is switched off (`winlaunch.py:529`, `decoy_names = []`).
  - `uplaypc-s-ubisoft.cdn.ubi.com` fails every split.
  - **Hypothesis, not shown:** that "Connection lost" is caused by DMX.
  - **Unknown:** whether the DMX client uses the system proxy at all, and whether it trusts the Windows user root store. Both must be true for any no-admin fix.
- **E2. Port 80 is filtered by Host header (measured).**
  - Steam CDN, Roblox setup and Ubisoft CDN hosts get a `307` to the campus block page.
  - The filter reassembles the stream, so splits do not help.
  - Neither platform handles port 80 today.
  - **Unknown:** whether any app we care about still uses plain HTTP.
- **E3. Ports other than 443 are not SNI-filtered (measured).** Steam's connection servers (CM) on 27019/27020 complete TLS directly. Game UDP is not filtered by name. Blocking by IP address is not proven either way.
- **E4. Steam downloads go over 443 (measured).** 24 of 25 content servers are HTTPS-mandatory, and all work with head8. This means download throughput matters for any design that puts bytes through Python.
- **E5. Some hosts get the campus certificate instead of a reset (measured).** This applies to EA, Riot auth, BattlEye, Epic dev and krunker. The race already rejects that certificate. The Xbox auth hosts fail every split, but the upper-case SNI works for `user.auth`.
- **E6. Proxy-only Windows cannot cover everything (inferred).** It cannot reach:
  - SYSTEM services: EasyAntiCheat, BEService, Steam Client Service, Gaming Services;
  - games with their own sockets or TLS stack;
  - Store/UWP apps;
  - anything started from Explorer.

  In CI, only steamstatic hosts went through the proxy. **We do not know which processes go direct.** That is the most important unknown, and the Phase 1 report measures it.
- **E7. Windows bugs (code-read).**
  - Bloxstrap and Fishstrap are launched without `-player`, so they open their settings window.
  - There is no WATCH entry for the Roblox player-to-installer handoff.
  - frontproxy plain HTTP handles only the first request on a keep-alive connection, and that path does not check `is_sinkhole()`.
  - `ProxyOverride` covers only `172.16.*`.
  - `netid` on Windows has no gateway, so verdicts are keyed by the local /16 only.
  - Windows has no `bypass report`.
  - The Windows connectivity check (NCSI) goes through the proxy.
- **E8. Roblox on Windows has never run under bypass (unknown).**
  - The player crashes in CI even without bypass (0xC0000409).
  - Forum reports say its libcurl ignores WinINet.
  - Whether it reads `HTTPS_PROXY` is unknown.
  - frontproxy is a CONNECT tunnel, so Roblox's own `cacert.pem` does not matter for proxy mode.
- **E9. Linux: Steam moves games into `app.slice` scopes (measured without a game).** A drop-in `app-steam-.scope.d/50-bypass.conf` with `Slice=bypass-apps.slice` keeps them in the bypass slice. The same works for flatpak.
- **E10. Namespace-mode limits on Linux (measured).** No outbound broadcast (LAN discovery). P2P replies on ports 32768-60999 are dropped.
- **E11. Steam single instance (code-read).** Today `bypass steam` exits if Steam is already running (`winlaunch.py:537`). Steam starts at login by default, so this is the normal case for most students, not an edge case.

## 2. What "every Steam game" can mean

**Goal:** on a campus Windows PC, a student runs `bypass steam` (or Steam starts through bypass at login). Steam, its store, login, downloads and the online services of the games it starts then work. Ubisoft Connect stays online if it can be reached without decrypting its traffic, or with decryption the student agreed to.

**Achievable**
- **TCP 443 from processes that honor the proxy, with no admin.** That is the Steam client, its web views and download path (to be confirmed by the report), WinINet/.NET/CEF launchers and env-aware runtimes.
- **TCP 443 from processes that ignore the proxy.** This needs packet capture (Phase 4): admin rights and a kernel driver.
- **TLS on other ports, game UDP and Steam Datagram Relay.** These are not filtered today, so bypass leaves them alone.
- **Hosts that no split reaches** (DMX, Xbox auth). The case-SNI relay can reach them, but only for apps that send their traffic to us *and* trust our CA.

**Cannot be promised**
- **Games whose anti-cheat refuses a loaded WinDivert driver.** The driver is loaded for the whole Steam session, not per game (see Phase 4).
- **Proxy-ignoring traffic when the student has no admin rights.** Lab PCs and standard accounts cannot elevate at all.
- **Apps that pin certificates or ship their own CA, for hosts that only the relay reaches.** Only a tunnel helps there (Phase 7).
- **Services blocked by IP address.** None is proven so far.
- **ARM64 Windows.** WinDivert has no ARM64 driver.
- **A trick that keeps working.** The campus can fix the case sensitivity at any time.

`bypass report` must say which of these cases a student's game is in.

## 3. Phases

Phases are in order of execution. Every phase after Phase 1 has an explicit **gate**: data that must exist before work starts.

### Phase 1: Windows fixes and `bypass report` (no admin)

**What**
1. **Roblox launch**
   - Pass `-player` to `bloxstrap.exe` and `fishstrap.exe`.
   - Add WATCH entries: `robloxplayerbeta.exe` and `robloxplayerinstaller.exe` both map to `[RobloxPlayerInstaller.exe, RobloxPlayerBeta.exe]`.
2. **Steam already running**
   - Explain the situation, and on `--restart`, run `steam.exe -shutdown`.
   - Wait up to 60 s for every `steam*.exe` to exit, then relaunch under bypass.
   - Never kill Steam: a forced kill can corrupt a download in progress.
   - Add an opt-in `bypass autostart steam` that replaces Steam's HKCU `Run` entry with `bypass.cmd steam -silent`, saving the original. `bypass autostart --off` and uninstall restore it.
3. **frontproxy plain HTTP**
   - Parse every request on a keep-alive connection, with one upstream per host:port.
   - Rewrite the Host header and the absolute URI for each request.
   - Switch to splice on CONNECT or Upgrade.
   - Check `is_sinkhole()`.
4. **ProxyOverride**
   - Add `<local>`, 10.\*, 172.16-31.\*, 192.168.\*, 169.254.\* and the campus login host.
   - Add the NCSI hosts (`www.msftconnecttest.com`, `ipv6.msftconnecttest.com`) so Windows does not report "No internet".
5. **netid:** read the default gateway through `iphlpapi GetBestRoute` (ctypes).
6. **`bypass report`** (Windows and Linux) writes a zip containing:
   - the last runs' `proxy.log`, the doctor output, `verdicts.json` and the config rules;
   - the HKCU Internet Settings and their backup, `netsh winhttp show proxy` and the proxy environment variables;
   - the Windows build, CPU architecture, the AV product and the Memory Integrity state;
   - app logs with tokens removed: Steam `connection_log`/`content_log`, the last 3 Roblox logs, Bloxstrap logs and Ubisoft `launcher_log.txt`;
   - **a connection snapshot every 5 s during a `-v` run.** It uses `GetExtendedTcpTable` with process names and lists every process that connects to remote :443/:80 directly, plus every v6 connection. This is the "ignores the proxy" list.

   User names, SteamIDs and tokens are removed. The report prints the zip path and a summary of the contents. bypass never uploads it.
7. **Roblox web joins (URL handler)**, only after the report shows that Roblox honors `HTTPS_PROXY`:
   - Register an HKCU `roblox-player` handler that points at `bypass.cmd roblox-uri "%1"`.
   - It chains to the saved previous handler. If bypass is missing or fails, it runs that previous handler unchanged, so joins never break.
   - Bloxstrap and the Roblox updater re-register their own handler, so `bypass doctor` checks and repairs it. It is removed on uninstall.

**Dropped from 0.6:** a persistent `HTTPS_PROXY` in `HKCU\Environment`. If bypass crashes, it stays behind and points every new program (git, pip, curl, games) at a dead port until the next logon. That is too risky for a fallback that is not yet proven useful.

**Verified by**
- Unit tests in `tests/test_windows.py`: the `-player` argument, the WATCH chain, ProxyOverride, `Run` save and restore, the URL handler (fake winreg, including the case where the previous handler is missing), frontproxy multi-host keep-alive, and report redaction.
- CI Steam step: wait for the login page, upload the full proxy log and the connection snapshot as artifacts.

**Gate for everything below:** at least one campus Windows report from `bypass -v steam`, `bypass -v roblox` and Ubisoft Connect. It must answer:
1. Which processes go direct?
2. Does Roblox use `HTTPS_PROXY`?
3. Does Ubisoft DMX go through the proxy?
4. Is plain HTTP used anywhere?

### Phase 4a: WinDivert feasibility (run alongside Phase 1, cheap)

This part removes risk only. It ships no feature.
- `pkt.py`: pure-Python IPv4/IPv6/TCP parse and rewrite, with checksums. Unit-tested on Linux.
- A minimal `windivert.py` binding.
- One CI step that opens a "false" filter and records:
  - the error code,
  - the Authenticode signature,
  - the Memory Integrity state,
  - Defender's reaction to the bundled DLL and SYS (`Get-MpThreatDetection` after a scan).

  If GitHub's runner refuses the driver (1275), all capture testing becomes manual. We should know that before building Phase 4b.

### Phase 3: case-SNI relay (opt-in)

**Gate:** the report shows the target app's connections reaching the proxy (system proxy, environment or Phase 4 capture).
- If DMX goes direct, this phase cannot help Ubisoft without Phase 4 capture. It then helps only Xbox auth and other apps that use the proxy.

**What:** a relay variant of decoy mode.
- The proxy ends the app's TLS with the bypass CA.
- It connects to the real IP with SNI `host.upper()`, or no SNI where that is measured to work.
- It verifies the server certificate against the real lower-case name.
- It is enabled per rule only (`bypass block dmx.upc.ubisoft.com --relay`). **It is never automatic in 0.6.**
- When the app rejects our certificate (a client TLS alert), the host is marked `pinned` and sent to the tunnel tier, as `policy.py` already does.

**CA safety**
- Generate a **separate relay CA with X.509 nameConstraints** that allow only the relay hosts. Windows enforces these, so a stolen key cannot impersonate a bank. Adding a host regenerates the CA.
- The key file is readable only by the user.
- Install with `certutil -user -addstore Root`. This needs no admin and shows one Windows warning dialog.
- Uninstall, and `bypass relay --off`, remove it by thumbprint.

**Diagnostic:** an upper-case-SNI, verify-only probe in `bypass test` and `bypass report`. It separates "filtered by SNI" from "blocked by address", and it notices when the campus fixes the case sensitivity.

**Verified by**
- Unit tests: SNI selection, the certificate check against the lower-case name, the nameConstraints extension, and a fake DPI that resets only lower-case SNI.
- Live on Linux: `bypass curl https://dmx.upc.ubisoft.com`.
- Campus Windows: Ubisoft Connect stays online for 30 minutes, **or** the log shows a client alert, which means Ubisoft rejects the CA and the answer for DMX is Phase 7.

### Phase 4b: Windows capture (admin, opt-in) - only if the report shows important direct traffic

**Gate**
- Phase 4a passed (or manual driver tests on campus are accepted instead).
- The report shows games or services the student needs connecting directly to :443.

**Design:** NAT to the existing proxy (WinDivert 2.2.2, NETWORK layer). The full race, verdict memory and relay/tunnel tiers then apply.

Changes from the draft:
- **Scope.** Scope is the launcher's Job Object plus a fixed list of service image names (`EasyAntiCheat*.exe`, `BEService*.exe`, `SteamService.exe`). SYSTEM services are never in the user's job. Processes that break away from the job (`CREATE_BREAKAWAY_FROM_JOB`) are logged as escapes in the report.
- **Proxy-honoring traffic is not captured.** It already goes to loopback, so Steam downloads that use the system proxy do not pay the Python NAT cost twice.
- **Listener exposure.** Redirected SYNs arrive at the interface IP, not 127.0.0.1, so the capture proxy listens on a non-loopback address.
  - The proxy must accept only peers that have a live NAT entry, and close every other connection at once.
  - The temporary firewall rule is limited to the helper's python.exe.
  - Tests cover a LAN host connecting to the port.
- **IPv6.** In 0.6, capture IPv4 only. In-scope IPv6 SYNs to captured ports and QUIC are dropped (reject), so apps fall back to IPv4 or TCP. The campus has no external IPv6. The report records v6 use at home.
- **Fail-open.**
  - If the helper dies, packets go direct again: blocked sites fail, nothing else breaks.
  - Connections that were redirected at that moment are reset.
  - On startup, the helper cleans up a leftover firewall rule and WinDivert service.
  - It exits when the parent process handle signals.
- **Elevation risk.** The elevated helper runs code from the user-writable `%LOCALAPPDATA%` bundle, so any user-level malware could replace those files and get admin rights at the next UAC prompt.
  - Mitigation: before starting, the elevated helper checks SHA-256 hashes of its Python files and the WinDivert files against a manifest copied to a protected location at install time.
  - Doctor states the residual risk.
  - There is a UAC prompt on every run. No scheduled task in 0.6.
- **Throughput.** E4 shows that downloads use 443. Measure the Python NAT in CI (target 30 MB/s or more). If it is below target, ship Phase 6 for flows with known verdicts before making capture the recommended mode.
- **Wi-Fi offload.** Some adapters hide outbound SYNs from WinDivert. A self-test connection at startup detects this; if no redirect is seen, the run falls back to proxy mode and says so.
- **Driver failures.** Errors 5, 577, 654, 1275 and 1753 each get a clear message, then proxy mode. If the DLL or SYS is missing (quarantined by AV), bypass says which AV removed it, using SecurityCenter2.

**Anti-cheat (corrected).** WinDivert stays loaded for the whole Steam session, and bypass cannot know in advance which game Steam will start. So a per-game "refuse" or "fall back" is not possible within one run. Instead:
- Before loading the driver, scan the Steam libraries (`libraryfolders.vdf`, `appmanifest_*.acf`) for EasyAntiCheat/BattlEye/Ricochet folders. Also check for vgk and FACEIT services.
- If vgk or FACEIT is installed: **refuse capture.** Vanguard and FACEIT check drivers system-wide.
- If any EAC/BattlEye game is installed: require a per-run `--capture-ack-anticheat`. The warning says plainly that a ban is possible but not documented, and that unloading the driver needs `bypass capture --unload` (`sc stop`) or a reboot.
- There is **no automatic "refused" detection.** It cannot be tested reliably. Students report it through `bypass report`.
- **The README must state the ban risk before the first capture run.**

**Modules:** `windivert.py`, `pkt.py`, `pidmap.py` (SOCKET-layer events, a hold queue and the TCP table as fallback), `divertnat.py`, `wincapture.py`.
- `proxy.orig_dst` becomes pluggable.
- On Windows, the proxy's own upstream sockets bind to a port block checked against `excludedportrange`.
- WinDivert 2.2.2-A is shipped unmodified, with its SHA-256 pinned, its LGPL/GPL texts and the source URL.

**Verified by**
- Linux unit tests: pkt v4/v6 round trips, NAT collisions and expiry, the hold queue, filter strings, a fake WinDivert fed with recorded packets, and rejection of non-NAT peers.
- Windows CI, only if 4a showed the driver loads:
  1. a fake DPI on a lower-priority handle;
  2. `curl --noproxy '*'` and HttpClient with `UseProxy=$false` succeed;
  3. a curl outside the job is not in the log;
  4. QUIC and v6 fallback;
  5. kill the helper, then direct traffic works, the firewall rule and WinDivert service are cleaned up, and the next start reports clean;
  6. a LAN-peer connection to the port is refused;
  7. throughput.

  CI is not on campus. It proves redirection, not that the filter is beaten.
- Campus, manual:
  - Steam login, store and a download;
  - 3-5 free games, one of them with EAC, on a throwaway account;
  - Ubisoft Connect;
  - one PC with Memory Integrity and Smart App Control on.

### Phase 2: port 80 upgrade

**Gate:** the report shows an app we need making plain-HTTP requests to a blocked host. E4 suggests Steam may not.

**What:** when an upstream answers 307 to the campus block page, remember that the host's port 80 is blocked.
- Re-send **GET and HEAD only** over HTTPS with the host's split winner, and stream the answer back as HTTP/1.1.
- Other methods, and hosts without working HTTPS, get the block page unchanged.
- A shared `httpup.py` is used by `proxy.py` and `frontproxy.py`.
- On Linux, add an nft rule redirecting TCP/80. It excludes the campus login host so the captive portal keeps working.

**Verified by:** a unit test with a fake 307 upstream, and a live run on Linux against the Steam CDN and Roblox setup URLs.

### Phase 5: Linux cgroup capture (sudo once) - separate track, not part of the Windows goal

This is the same as the existing PLAN-0.5 design, plus the E9 drop-ins for Steam and flatpak, reference-counted with cleanup of stale entries.
- The canary must pass before the app starts. If it fails, use namespace mode. The app never runs uncaptured.
- **Rootless parts that can ship before sudo testing:** the drop-in manager, slice parsing and the canary protocol, with unit tests.
- **Root parts** wait for a spare PC or VM where sudo is allowed, and for a free native game and a free Proton game installed here.
- **Unknown:** pressure-vessel's own scope name, the flatpak portal sub-sandboxes, and behaviour on systemd 249/252.

### Phase 6: Windows in-place split (fallback)

**Gate:** Phase 4b throughput or stability is not good enough.

GoodbyeDPI-style splitting of the ClientHello only, with segmentation strategies (about 95% of learned winners). It fails open and only ClientHello packets reach Python. The split offsets are shared with `probe.split_points()`.

### Phase 7: tunnel tier

**Gate:** Phase 3 shows that Ubisoft rejects the relay, or the report shows a host blocked by address.

A per-host tunnel, used only after splits and the relay have failed. Candidates: a student's off-campus relay over SSH or WireGuard, or Tor bridges. For apps that ignore the proxy, it needs Phase 4b.

## 4. Risks

- **Anti-cheat bans.** The evidence is anecdotal, the effect lasts the whole session and the stakes are the account. Mitigations: capture is opt-in, refused when Vanguard or FACEIT is installed, needs explicit acknowledgment when EAC/BattlEye games are installed, and the driver is unloaded after the run. Test only on throwaway accounts.
- **Defender and other AV.** They may quarantine WinDivert or the bundle; Kaspersky, Norton and ESET are known to flag it. Phase 4a measures Defender. Doctor detects missing files.
- **Driver load failures.** Memory Integrity, Smart App Control, another WinDivert version (654) or a VM (1275). Each gets a clear message and proxy mode.
- **Elevation as an attack path.** User-writable code runs as admin. The hash manifest reduces this but does not remove it.
- **Exposed listener in capture mode.** The non-loopback proxy port must reject peers that are not in the NAT table.
- **Leftover state after a crash.** The system proxy (handled by RunOnce plus recovery), the `Run` and URL-handler entries, the firewall rule and the WinDivert service. Every one of them is cleaned up at startup and by doctor.
- **Steam single instance and autostart.** Without Phase 1 item 2, most runs fail before they start.
- **Relay CA trust.** Local decryption is a privacy change. nameConstraints, per-host opt-in and removal on uninstall limit it.
- **The campus closes the case-sensitivity gap.** The diagnostic probe detects it, and the race and tunnel tiers remain.
- **Testing gap.** CI is not on campus, cannot run the Roblox player and may not load WinDivert. Most claims need the campus report.

## 5. Decisions needed

1. **D5 first: a Windows test PC on campus.** Without its report, Phases 2, 3 and 4b cannot start.
2. **D1: admin and a kernel driver (capture)?** Recommended: yes, opt-in, x64 only, with the anti-cheat rules above. Only if the report shows important traffic going direct.
3. **D2: the case-SNI relay?** Recommended: yes, per host, with a name-constrained CA. Never automatic in 0.6.
4. **D3: UAC prompt on every run.** Recommended: yes for 0.6, with no scheduled task.
5. **D4: tunnel.** Decide only after the Phase 3 result.
6. **D6: order.**
   1. Phase 1 and Phase 4a in parallel.
   2. The campus report.
   3. Phase 3, then Phase 4b, then Phase 2, each only if its gate is met.
   4. Phase 5 as a separate Linux track.
   5. Phases 6 and 7 only if their gates are met.
7. **D7: `bypass autostart steam`** (replacing Steam's login entry)? Recommended: yes, opt-in.

## 6. Phase 1 and 4a results (0.6.0)

Implemented:
- Roblox: `-player` for Bloxstrap/Fishstrap (a `roblox-player:` link stays its argument);
  the player/installer hand-off is watched with a 3-check grace, so a gap between the
  installer exiting and the new player starting does not end the run.
- Steam: `bypass --restart steam` (`steam.exe -shutdown`, waits up to 60 s, never kills);
  without it, the "already open" message names both options. `bypass autostart steam` /
  `--off`, restored on uninstall, checked by doctor ("replaced" when Steam rewrote it).
- frontproxy plain HTTP: every request on a keep-alive connection is parsed and routed to
  its own host (one upstream per host:port), Content-Length / chunked / close-delimited
  bodies, HEAD/204/304, 1xx, Upgrade -> splice, one retry when an idle upstream was closed,
  sinkhole check, and a `-> plain http` log line so the report shows whether port 80 is used.
- ProxyOverride: `<local>`, 10/8, 172.16/12, 192.168/16, 169.254/16, `[::1]`, the campus
  login host and the NCSI hosts.
- netid: the Windows gateway via `GetBestRoute` (verdicts learned on Windows before 0.6 are
  relearned once, because the network id changes).
- `bypass report` (both OSes) and the connection snapshot (`wintcp.py`, every 5 s in every
  Windows run, not only `-v`: it costs one table read).
- Phase 4a: `pkt.py` (tested against a known IPv4 vector and an independent TCP checksum),
  `windivert.py` (binding + `selftest`), CI job `windivert-check` (records only).

### Phase 4a result (CI run 44823514937, windows-latest, 2026-11-20)

- `WinDivert-2.2.2-A.zip` SHA-256 `63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15`;
  `x64/WinDivert64.sys` `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2`,
  `x64/WinDivert.dll` `C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2`.
- **The driver loads**: `opened: true`; one real outbound SYN was sniffed and parsed in 0.01 s.
  The TCP checksum of the captured packet was not filled in (`tcp_checksum_valid_flag: false`,
  checksum offload), as expected: capture must recompute checksums before sending.
- Signature: the `.sys` is valid, signed by 成都密思听科技有限公司 (a Chengdu company that
  re-signed 2.2.2 as "-A"), not by the WinDivert author; the DLL is unsigned. Some students
  and antivirus products may distrust that signer: the README must say so before Phase 4b.
- Machine: VBS status 2 (running) but no security service running (Memory Integrity off).
  Phase 4b CI tests can therefore run on GitHub; Memory Integrity "on" still needs a campus PC.
- Defender: real-time protection is off on GitHub images, so the scan proves nothing about
  quarantine. That must be checked on a student PC.

### Phase 1 on CI (run 44824571881)

- `bypass --restart steam` closed a running Steam with `-shutdown` and reopened it through
  bypass (the first attempt, without resending, timed out while Steam was still starting:
  the request is now repeated every 20 s, up to 90 s).
- `bypass autostart steam` / `--off` and `bypass report` work; no user name in the report.
- The only plain-HTTP requests seen were Windows certificate-revocation checks
  (`*.c.lencr.org`), not Steam content: no sign yet that Phase 2 is needed.
- The connection list shows what a real campus report will show: system services
  (svchost, StartMenuExperienceHost, lsass) connect around the proxy. A student report is
  still needed for games and anti-cheat services.

## 7. First campus Windows report (2026-11-24, three `bypass report` zips)

Windows 11 26200, x64, Defender, **Memory Integrity on**, Geph5 (a VPN client) installed.

- **Steam works** through `bypass on` (store, community, CM servers: all `split (known head8)`).
- **Ubisoft Connect goes through the proxy**, including DMX (`dmx.upc.ubisoft.com:443 -> split
  (rule)`): gate question 3 answered, yes. It fails because **IISc now intercepts DMX's TLS**:
  the app receives a forged certificate (subject copied from Ubisoft, issuer
  `CN=login.iisc.ac.in, O=IISc`) and refuses it (`0x800B0109 CERT_E_UNTRUSTEDROOT`,
  launcher_log "Demux connection is not set up"). Trackmania needs DMX, so it does not start.
  - Measured from campus: any SNI naming Ubisoft, **in any letter case**, gets the forged
    certificate (the case trick no longer works for `*.ubi.com`/`*.ubisoft.com`; it still works
    for Steam). The same IP asked with **no SNI** or a decoy SNI, **in TLS 1.2**, returns the real
    certificate (Sectigo, valid for `dmx.upc.ubisoft.com`). Python's nameless TLS 1.3 is cut.
  - Ubisoft Connect validates with Windows CryptoAPI (the error is a CryptoAPI code), so it
    should accept a relay whose CA is in the user's Root store: **the Phase 3 gate is met**, with
    the relay asking with no name, not an upper-case name.
- **Roblox installer**: `SslConnectFail` on `clientsettingscdn.roblox.com`; at least one of its
  connections went direct. Browsers save it as `RobloxPlayerInstaller-XXXX.exe`, which bypass did
  not recognise. The proxy log of that run was empty because of `-v` (fixed in 0.6.1).
- **qBittorrent** connects around the proxy (trackers on 443) and its peer traffic is not TLS:
  BitTorrent is blocked by protocol, not by name. Out of scope for splits and the relay.
- `g.live.com` (Microsoft) is unreachable by every method; not needed by the games tested.

Fixed in 0.6.1 from this report:
- `-v` keeps the proxy log in the run folder too (the report had empty logs).
- The relay **verified nothing upstream** (`CERT_NONE`): with a network that forges
  certificates, a forgery would have been passed to the app as trusted. It now checks the
  public roots and the real name, and its probe does the same with a handshake only (DMX is not
  HTTP). Relay candidates include "no name"; the relay's own connection is TLS 1.2.
- Leaves now carry key identifiers (Python 3.13+ refused them).
- Windows: stale `verdicts.json.*.tmp` files (30 on this PC) are removed and no longer left
  behind; run folders are pruned to the last 15; installer names with a browser suffix are
  recognised.

Next (Phase 3 on Windows): a pure-Python CA and leaf issuer (the Windows bundle has no
`openssl`), name-constrained to the relay hosts, installed with `certutil -user -addstore Root`,
and the relay enabled per rule (`bypass block dmx.upc.ubisoft.com --decoy`).

## 8. Phase 3 built (0.6.2): the relay on Windows

- `bypass block <site> --relay` (`--decoy` still works) makes a relay site. On Windows this
  creates a CA in pure Python (`x509lite.py`: RSA-2048, SHA-256, nameConstraints limited to the
  relay sites; checked against `openssl verify -x509_strict` in the tests), issues the site's
  leaf up front, and adds the CA to the current user's Root store with `certutil -user
  -addstore Root` (one Windows dialog). Changing the list replaces the CA (the old one is
  removed from Windows); removing the last site, `bypass relay --off` or uninstall removes it.
- On Windows the relay is used only for relay sites and only while Windows trusts the CA; the
  automatic relay fallback stays off. The relay asks the server with no name (TLS 1.2) and
  checks the real certificate against the real name.
- Live on campus (2026-11-24): a client trusting the relay CA reached the real
  `dmx.upc.ubisoft.com` through the Windows-style proxy (CONNECT -> relay -> nameless TLS 1.2,
  verified Sectigo certificate).
- CI checks that Windows accepts the DMX leaf and refuses a `www.google.com` leaf from the same
  CA, and runs Windows' curl (Schannel) through the relay to the real DMX.
- Revocation: Schannel refuses a leaf without revocation information (curl exit 35). The relay
  CA now signs an empty CRL; each leaf names `http://127.0.0.1:<port>/bypass-relay.crl` (port
  fixed per CA), served by every bypass run that uses the relay. `file:///` distribution points
  do not work (Windows: RevocationStatusUnknown, OfflineRevocation). CI: chain with revocation
  online passes; Windows' curl with revocation checks on reaches the real DMX through the relay.
- Open: whether Ubisoft Connect pins certificates beyond Windows' trust. The campus test
  answers it: Trackmania starts, or launcher_log.txt says why.
