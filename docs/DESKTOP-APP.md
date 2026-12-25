# The Bypass desktop app

One switch and a list of exclusions. Developer mode adds single apps, live logs and network
diagnosis. The `bypass` command stays for terminals and for Linux.

## Architecture

```
 Start menu "Bypass"  ->  pythonw -m bypassd.gui
                            |
                            |  bypassd/gui/server.py   HTTP + JSON API on 127.0.0.1:<random>
                            |    token in the URL fragment, Host check, JSON-only POST, CSP
                            |
   Edge (app window, own  <-+  bypassd/gui/static/     index.html, app.css, app.js, icon.svg
   profile, no proxy)       |
                            |  bypassd/gui/sessions.py  one session = one bypass command:
                            |    python -m bypassd [--tor] [--system] -- <program> <args>
                            v
                      bypass command (unchanged CLI)  <->  bypassd/sessionlink.py
                        winlaunch.run: FrontProxy, Windows proxy setting, Tor, relay
                        writes status.json, watches for a "stop" file
```

| Module | What it does |
|---|---|
| `bypassd/gui/server.py` | The local API, background jobs (checks, connection test, report, relay), the window's life cycle |
| `bypassd/gui/sessions.py` | Starts sessions as separate processes; reads each session's proxy log to say how it is *really* connecting; turns CLI messages into plain words |
| `bypassd/gui/catalog.py` | The app tiles (Steam, Roblox, browsers) and, per app, whether only it or the Windows proxy setting is affected |
| `bypassd/gui/checks.py` | Diagnostics as structured items; the connection test through a temporary proxy |
| `bypassd/gui/desktop.py` | The app window, the Open dialog, open programs, the sign-in entry |
| `bypassd/gui/tray.py` | The icon by the clock |
| `bypassd/gui/prefs.py` | `%APPDATA%\bypassd\gui.json` (theme, recent apps, Tor fallback, consent per app) |
| `bypassd/sessionlink.py` | The two files between a session and the app (status, stop) |
| `release/windows/bypass.iss` | The Inno Setup installer |

### Design decisions

- **A web page in an Edge app window, not tkinter or Qt.** The bundled embeddable Python
  has no tkinter, and Qt would add 50+ MB. Edge's engine is on every Windows 10/11; HTML and
  CSS give a modern, themeable interface with no new dependency. The window uses its own
  profile (`%LOCALAPPDATA%\bypassd\gui-window`) and `--no-proxy-server`, so it is separate
  from the user's own Edge and always reaches the app. If Edge is missing, Chrome or Brave is
  used; failing that, the default browser (then **Close Bypass** in Settings ends the app).
- **Every session is the existing command in its own process.** No networking code is
  duplicated, the CLI is the single source of behaviour, and a crash of the app leaves running
  sessions intact (the next start finds them again). The run reports its state in
  `status.json` and stops when the app creates a `stop` file (on Linux also on SIGINT).
- **"Connected" is never shown because a program started.** The status comes from the
  session's proxy log: direct / alternative (split) / relay / Tor connections and failures in
  the last two minutes. A program that never connects stays at *Checking connection*, with a
  hint after 45 s that it may ignore per-app settings.
- **The Windows proxy setting only with consent.** Per-app methods (browser flag, proxy
  variables) are used where they work. For apps that only follow the Windows setting (Steam,
  Roblox, Firefox, "All apps") the app explains which other apps are affected and asks first
  ("don't ask again" per app). Only one such session runs at a time. The setting is verified
  after it is set (a policy-controlled setting is refused before the program starts), and is
  restored exactly on Stop, on window close, on a killed run (Restore button, `bypass off`,
  and the existing RunOnce entry after a reboot).
- **Stop closes only what the session started:** the program's own process tree with a normal
  close request (forced after 15 s), the program a launcher handed over to (Roblox), and Steam
  only via `steam -shutdown` (never forced).
- **The relay certificate is never installed silently.** Settings > "Ubisoft Connect fix"
  explains what trusting it means (only `dmx.upc.ubisoft.com`, bypass can see that one
  connection, removable) before Windows' own confirmation dialog.
- **The local API** accepts only requests from the page this process opened: a random token
  (in the URL fragment, never sent over the network), an exact Host header (no DNS rebinding),
  JSON bodies only (no form posts from websites), a strict Content-Security-Policy, and an
  allow-list for files the app may reveal or links it may open.
- **One click opens an app.** Tiles are the known apps found on the PC plus apps the user
  added; options (extra arguments, the Windows proxy setting) are behind each tile's "...".
  Running sessions are stable rows: only their numbers and log update in place, so buttons
  never move under the pointer.
- **Bypass's own window is not "the user's Edge".** The window's browser processes (and
  their children) are recognised by their profile folder in the command line (Toolhelp
  snapshot + NtQueryInformationProcess), so Edge can be opened through Bypass while the app
  window is open, and restarting the user's Edge never closes the app.
- **Open already? Ask, then restart.** Steam, Roblox and browsers keep one running copy;
  a new launch would just hand over to it. The app asks first, then closes it (Steam via
  `steam -shutdown`, browsers with a normal close, then forced for background processes
  such as Edge's Startup Boost) and reopens it through Bypass (browsers with their tabs).
- **Launchers.** A program that starts the real app and exits keeps its session alive while
  what it started runs (process tree followed every second).
- **Added apps.** A Windows GUI program (subsystem 2 in its .exe header) follows the Windows
  proxy setting, so it is started with it; console tools get proxy variables.
- **All apps** is a switch, not an app. With it on, Steam/Roblox/Firefox just open (the
  setting already points at Bypass). Hints name apps that still connect directly (they were
  open before) and suggest the Ubisoft fix when Ubisoft's server keeps failing.
- **Microsoft Store apps** may not connect to this PC (AppContainer isolation), so All apps
  cuts them off. Settings offers Windows' own `CheckNetIsolation LoopbackExempt` for this
  user's Store apps in one elevated step (one prompt); the SIDs added are recorded and only
  those are removed by Undo or uninstall.
- **Exclusions** are kept in `config.json` and followed by a running session within a second.
  Sites go into the Windows proxy setting's own exception list (after the user's own entries,
  which are kept), so programs don't even contact Bypass for them. Apps are recognised by the
  process that owns the loopback connection, including the embedded browser of an app.
- **When in doubt, step aside.** Local addresses are never raced. A site no method can verify
  (old TLS, a private certificate authority) gets the app's own plain connection, unchanged.
- **The window can close.** `tray.py` (plain Win32 through ctypes) keeps an icon while Bypass
  is on; closing the window while it is off ends the app.
- **No fake settings.** There is no choice of method: the engine always chooses per site.

## Installer

Inno Setup 6, per user (`PrivilegesRequired=lowest`), into `%LOCALAPPDATA%\Programs\bypass`
(the same folder as the zip's Install.cmd, so an old install is upgraded in place):

- Start menu **Bypass**, optional desktop shortcut, entry in Settings > Apps.
- Optional task "Add the bypass command" (user PATH).
- Before an upgrade, a running app is asked to stop its sessions and close.
- Uninstall runs `python -m bypassd unregister` first: stops sessions, restores the Windows
  proxy setting, removes the Steam autostart and "open at sign-in" entries, removes the relay
  certificate, the PATH entry and the working files in `%LOCALAPPDATA%\bypassd`. It then asks
  whether to remove the settings in `%APPDATA%\bypassd` (kept on a silent uninstall).
- **Not code-signed.** SmartScreen will warn until it is signed with a real certificate.

## Building a release

Normally automatic: bump the version and push; see [RELEASING.md](RELEASING.md). By hand:

1. On Linux: `release/build-bundles.sh` → `dist/bypass-linux.pyz`, `dist/bypass-windows.zip`
   (downloads the embeddable Python once, checked against a pinned SHA-256).
2. The installer, either:
   - push to GitHub: the `installer` job of `.github/workflows/test.yml` builds
     `Bypass-Setup-<version>.exe`, tests it, and uploads it as the `installer` artifact
     (`gh run download <run> -n installer -D dist`); or
   - on Windows with Inno Setup 6 (`winget install JRSoftware.InnoSetup`):
     `powershell -ExecutionPolicy Bypass -File release\windows\build-installer.ps1`
3. `release/make-release.sh` builds the wheel and source tarball.

The version comes from `pyproject.toml` (also set it in `bypassd/__init__.py`).

## Tests

- `tests/test_gui.py` (any OS): log-based status, error wording, prefs, argument parsing,
  `close_app`, the proxy-setting verification and restore, the session link, real sessions
  (start → connected → stop → cleaned up; a program that cannot start; sessions surviving an
  app restart), the API's token / Host / JSON checks, consent before the Windows proxy
  setting, a full session through the API, the diagnostics job, window-close detection.
- `tests/windows_installer.ps1` (CI, Windows): builds and installs the setup silently; checks
  the Start menu shortcut, the Settings > Apps entry, PATH; drives the installed app: checks,
  connection test, an app-only session (proxy setting untouched, Stop closes the program),
  "All apps" (consent required, setting set, a request through it, second session refused,
  restored exactly), a killed session and Restore, a broken program, the report (no user name,
  no private key), quit; opens the real window from the Start menu and screenshots it
  (off, on, dark, developer mode); closing it keeps Bypass on; a second start reuses the app; upgrade keeps settings; silent uninstall
  leaves nothing but the settings; reinstall without the bypass command; uninstall again.

## Not verified yet

Tested in CI on Windows (Server 2025): the switch, exclusions by site and by app, the tray icon
keeping Bypass on after the window closes, the sign-in start, diagnosis, install, Start menu and Settings > Apps entries, the app
window, Chrome/Edge/Firefox tiles with their icons, Edge restarted through Bypass while the user's
Edge and the Bypass window were open, an app-only session, All apps (consent, setting set and
restored exactly), a killed session and Restore, a broken program, Microsoft Store apps allowed
and undone (43 apps), the report, upgrade, uninstall, reinstall.

Still needs a real PC (or a person clicking):

- Steam, Roblox, Bloxstrap and Ubisoft Connect started from the app on a real PC behind a
  filtering network.
- Launchers that hand over (Discord's Update.exe, Epic, Riot, Battle.net): the process following
  is unit-tested, not run against those programs.
- Microsoft Store apps actually working while All apps is on (the exemption itself is tested).
- The Browse... dialog, the Ubisoft fix switch (Windows' certificate prompt), Tor fallback.
- Windows 10 and Windows on ARM; SmartScreen's reaction to the unsigned installer.
