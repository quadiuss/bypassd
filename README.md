# bypass

Run any program so that sites blocked by SNI filtering work for it, without a
VPN. Works on **Linux** and **Windows**.

```bash
bypass steam
bypass firefox
bypass flatpak run org.vinegarhq.Sober
bypass curl https://example.com
```

Each run gets its own rootless network namespace. Its HTTPS goes through a
small local proxy that picks, per site, the cheapest method that works and
verifies it:

1. **Direct**, when the site isn't blocked.
2. **Split**: the start of the TLS handshake is sent in pieces that the
   network's filter doesn't reassemble. The site answers with its own real
   certificate, so nothing is intercepted and speed is normal.
3. **Local relay** with a harmless SNI (fallback; needs the local CA trusted).
4. **Tor** (only with `--tor`), the last resort.

Game traffic (UDP) is never touched. Other programs are untouched. Everything
`bypass` started stops when the program exits.

## Install (no internet download needed)

Build the two shareable files once with `release/build-bundles.sh` (or take them
from a friend). Pass them around however you like: WhatsApp, Drive, USB.

| System | File | Install |
|---|---|---|
| **Windows** (recommended) | `Bypass-Setup-0.7.0.exe` (installer, Python included) | Double-click it. Then open **Bypass** from the Start menu |
| **Windows** (portable) | `bypass-windows.zip` (11 MB, Python included) | Unzip; **Open Bypass.cmd** runs the app from the folder, **Install.cmd** installs it with the `bypass` command |
| **Linux** | `bypass-linux.pyz` (130 KB, one file) | `python3 bypass-linux.pyz install` |

The Windows installer comes from CI (the `installer` artifact of the tests
workflow) or from `release/windows/build-installer.ps1` on a Windows PC; see
[docs/DESKTOP-APP.md](docs/DESKTOP-APP.md). Remove it in **Settings > Apps >
Installed apps > Bypass**; the zip version with `bypass uninstall`. Your
settings are kept unless you choose otherwise. Updating: install the newer
version over the old one.

On Windows: no administrator rights, no Python, no driver. Optional: `tor.exe`
for Tor fallback. **The installer is not code-signed**, so SmartScreen shows
"Windows protected your PC": choose More info > Run anyway. The bundled
`python.exe` is the official one, signed by the Python Software Foundation.

## Windows

**The Bypass app** (Start menu > Bypass) is the easy way: choose an app (Steam,
Roblox, Chrome, Edge, Firefox, Brave, or any program with Browse), press
**Start**, and Bypass shows whether it is really connected (from what its proxy
actually did, not just because the program started). Press **Stop** to close the
app and undo everything. A first-run check, Diagnostics (with a connection test,
a "Restore Windows proxy settings" button and a shareable report) and Settings
(Tor fallback, Steam at sign-in, the Ubisoft relay, theme) are in the same
window. When an app needs the Windows proxy setting, which affects other apps
too, Bypass asks first. How it is built: [docs/DESKTOP-APP.md](docs/DESKTOP-APP.md).

The `bypass` command does the same from a terminal (choose "Add the bypass
command" in the installer, or use the zip's Install.cmd):

```powershell
bypass roblox          # Roblox (through Bloxstrap if you have it)
bypass steam           # Steam; if it is already open: bypass --restart steam
bypass autostart steam # Steam starts through bypass when you sign in (undo: --off)
bypass chrome          # or msedge, brave, helium, firefox; close the browser first
bypass on              # every program that follows the Windows proxy setting, until Ctrl-C
bypass off             # undo the proxy setting if a run was killed
bypass report          # zip of logs and settings to share (personal data removed)
bypass block dmx.upc.ubisoft.com --relay   # Ubisoft Connect: see USAGE.md
```

With the zip's Install.cmd, the Start menu gets a **bypass** folder with the
app and these shortcuts. `bypass app` opens the app from a terminal.

Windows has no per-program network namespace, so `bypass` runs the same proxy
on 127.0.0.1 and points the program at it:

| Program | How it reaches the proxy |
|---|---|
| Chrome, Edge, Brave, Vivaldi, Opera | `--proxy-server` flag, this browser window only |
| Firefox, Steam, Roblox | the Windows proxy setting, on while the program runs, then restored exactly |
| Anything else | `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` for that program |

While the Windows proxy setting is on, other programs that follow it also go
through `bypass`; sites that are not blocked still go direct. Your previous
setting comes back when the program closes, when the console window is closed,
and after a reboot or sign-out (a one-time "RunOnce" entry); `bypass off` does
it by hand. If another tool (a VPN client, Clash) changes the setting while
bypass runs, bypass leaves that tool's setting alone.

Limits on Windows:
- A program that ignores every proxy setting cannot be captured. During each run
  bypass notes which programs connected to the web around it; `bypass report`
  lists them (anti-cheat services and some games are expected there).
- **Roblox from the Microsoft Store** cannot connect to a local proxy; install
  Roblox from roblox.com instead (`bypass doctor` detects this and shows the
  one-line admin alternative).
- A group policy that makes proxy settings per-machine (some managed PCs)
  stops `bypass on`; `bypass chrome` and other flag/env programs still work.
- `bypass` is a `.cmd` file, so `cmd.exe` reads its arguments first: an
  argument containing a line break is cut there, and `%NAME%` pairs are
  expanded. Ordinary program names, URLs and options are unaffected.

## Linux requirements and limits

Linux with unprivileged user namespaces, Python 3.10+, and:

| Tool | Arch / CachyOS | Debian / Ubuntu | Fedora |
|---|---|---|---|
| pasta | `passt` | `passt` | `passt` |
| nft | `nftables` | `nftables` | `nftables` |
| unshare | `util-linux` | `util-linux` | `util-linux` |
| openssl | `openssl` | `openssl` | `openssl` |
| tor (optional, for `--tor`) | `tor` | `tor` | `tor` |
| certutil (optional, for browsers) | `nss` | `libnss3-tools` | `nss-tools` |

Run `bypass doctor` after installing: it lists anything missing (with the
install command for your distribution) and starts a test private network.

Limits on Linux:
- Snap apps (Ubuntu's Firefox) cannot start inside bypass; use the .deb or
  Flatpak version. bypass says so instead of failing.
- Ubuntu 24.04+ restricts user namespaces through AppArmor; `bypass doctor`
  shows the one setting to change.
- If the redirect cannot be set up, the program is not started (it never runs
  unprotected), and don't use `sudo bypass`.

## Install on Linux

Pick one:

```bash
pipx install bypassd                 # from PyPI (once published)
pipx install ./bypassd-0.7.0-py3-none-any.whl
```

```bash
tar xf bypassd-0.7.0.tar.gz && cd bypassd-0.7.0 && ./install.sh
```

On Arch-based systems, the `PKGBUILD` in [release/](release/PKGBUILD) installs it system-wide.

## Docs

- [USAGE.md](USAGE.md): everyday use, adding sites and apps, troubleshooting.
- [docs/DESKTOP-APP.md](docs/DESKTOP-APP.md): the Windows app and installer: design, building a release, what is tested.
- [bypassd/README.md](bypassd/README.md): technical reference and config.
- [bypassd/COVERAGE.md](bypassd/COVERAGE.md): which clients and runtimes are covered.

## Tests

```bash
python3 -m pytest tests                       # unit, CLI and app tests, no network
BYPASSD_INTEGRATION=1 python3 -m pytest tests # also live tests (needs pasta, nft, network)
```

## Note

Bypassing a network's filtering may break its acceptable-use policy. Whether
to use this is your decision. MIT licensed.
