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

## Windows

```powershell
powershell -ExecutionPolicy Bypass -File release\windows\install.ps1   # or: pipx install bypassd
bypass roblox          # Roblox (through Bloxstrap if you have it)
bypass steam           # exit Steam first (Steam menu > Exit)
bypass chrome          # or msedge, brave, firefox; close the browser first
bypass on              # every program that follows the Windows proxy setting, until Ctrl-C
bypass off             # undo the proxy setting if a run was killed
```

Needs Python 3.10+ (python.org or `winget install Python.Python.3.12`). No
administrator rights, no driver. Optional: `tor.exe` for `--tor`.

Windows has no per-program network namespace, so `bypass` runs the same proxy
on 127.0.0.1 and points the program at it:

| Program | How it reaches the proxy |
|---|---|
| Chrome, Edge, Brave, Vivaldi, Opera | `--proxy-server` flag, this browser window only |
| Firefox, Steam, Roblox | the Windows proxy setting, on while the program runs, then restored exactly |
| Anything else | `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` for that program |

While the Windows proxy setting is on, other programs that follow it also go
through `bypass`; sites that are not blocked still go direct. If a run is
killed, the next `bypass` command (or `bypass off`) restores your setting.
A program that ignores every proxy setting cannot be captured on Windows.

## Linux requirements

Linux with unprivileged user namespaces, Python 3.10+, and:

| Tool | Arch / CachyOS | Debian / Ubuntu | Fedora |
|---|---|---|---|
| pasta | `passt` | `passt` | `passt` |
| nft | `nftables` | `nftables` | `nftables` |
| unshare | `util-linux` | `util-linux` | `util-linux` |
| openssl | `openssl` | `openssl` | `openssl` |
| tor (optional, for `--tor`) | `tor` | `tor` | `tor` |
| certutil (optional, for browsers) | `nss` | `libnss3-tools` | `nss-tools` |

Run `bypass doctor` after installing; it lists anything missing.

## Install on Linux

Pick one:

```bash
pipx install bypassd                 # from PyPI (once published)
pipx install ./bypassd-0.3.0-py3-none-any.whl
```

```bash
tar xf bypassd-0.3.0.tar.gz && cd bypassd-0.3.0 && ./install.sh
```

On Arch-based systems, the `PKGBUILD` in [release/](release/PKGBUILD) installs it system-wide.

## Docs

- [USAGE.md](USAGE.md): everyday use, adding sites and apps, troubleshooting.
- [bypassd/README.md](bypassd/README.md): technical reference and config.
- [bypassd/COVERAGE.md](bypassd/COVERAGE.md): which clients and runtimes are covered.

## Tests

```bash
python3 -m pytest tests                       # unit + CLI tests, no network
BYPASSD_INTEGRATION=1 python3 -m pytest tests # also live tests (needs pasta, nft, network)
```

## Note

Bypassing a network's filtering may break its acceptable-use policy. Whether
to use this is your decision. MIT licensed.
