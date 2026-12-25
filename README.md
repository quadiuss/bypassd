# bypass

**Find out how a network restricts traffic, and what still gets through.**

When a site doesn't open on a managed network, the browser says "connection reset" and nothing
more. bypass takes the connection apart step by step and names the cause: DNS blocking, a blocked
address, filtering by site name (SNI), or a replaced certificate.

```console
$ bypass diagnose blocked.example
  ok   Name lookup                        blocked.example is at 203.0.113.7.
  ok   Connection                         The server accepts connections (12 ms).
   x   Handshake with the real name       Cut off right after the name was sent.
  ok   Handshake with an unrelated name   The same server answers, so only the name makes the difference.
  ok   Handshake with the name split up   Works: first 8 bytes sent one by one, sent byte by byte.

blocked.example: Blocked by name (SNI filtering)
```

It can also apply what it finds: a local proxy picks, for each site, the first connection method
that reaches the real server, for one program or a whole PC. There is no VPN and no remote server.

Python standard library only. Linux and Windows. [How filtering works, and how to tell the kinds
apart](docs/HOW-FILTERING-WORKS.md) explains the ideas.

## How it works

```
 app ──► local proxy ──┬─ direct ────────────┐
                       ├─ split ClientHello ─┤  all tried together; the first one that gets the
                       │  (5 variants)       │  site's REAL certificate wins, and is remembered
                       │                     │  for this network
                       ├─ local relay        ┘  (only sites you choose)
                       └─ Tor                   (only if you ask)
```

- **Evidence before action.** Every method is checked against the public certificate authorities.
  A forged certificate counts as a failure, never as success.
- **The app's encryption is not opened.** Direct and split connections pass through unchanged:
  the app sees the site's own certificate. The optional relay is the exception; it is limited by
  X.509 name constraints to the sites you list and says so before it is set up.
- **Smallest possible footprint.** Linux: one program in a rootless network namespace (`pasta`,
  `nftables`). Windows: a proxy on 127.0.0.1, with the previous proxy setting restored exactly,
  even after a crash or reboot. No administrator rights, no driver.
- **It steps aside.** Local addresses, sites and apps you exclude, and sites it can't verify get
  their normal connection.

## The Windows app

One switch, and a list of what to leave alone. Developer mode adds per-app sessions, a live log of
every connection and the method it took, and the diagnosis above.

<img src="docs/images/diagnose.png" width="620" alt="Developer mode, Diagnose: each step of a connection to example.com with its result"> <img src="docs/images/home.png" width="290" alt="The app: one switch and the exclusions">

Download `Bypass-Setup-<version>.exe` from **Releases**. It isn't code-signed, so SmartScreen warns
first (More info > Run anyway). Python is included. `bypass-windows.zip` is the portable version.

## Linux

```bash
python3 bypass-linux.pyz install     # from Releases, or ./install.sh in a clone
bypass doctor                        # what is missing, and the command to install it
bypass diagnose example.com
bypass firefox                       # run one program through it
```

Needs Python 3.10+, `passt`, `nftables`, `util-linux`, `openssl` and unprivileged user namespaces.
Ubuntu 24.04+ restricts those through AppArmor; `bypass doctor` shows the setting. Snap apps can't
run inside it.

## Inside

| Part | What is interesting there |
|---|---|
| [`diagnose.py`](bypassd/diagnose.py) | Controlled comparisons that separate the causes; the conclusion is a pure, tested function |
| [`probe.py`](bypassd/probe.py), [`race.py`](bypassd/race.py) | Splitting a ClientHello at TCP or TLS level, HelloRetryRequest, racing verified handshakes |
| [`x509lite.py`](bypassd/x509lite.py) | A small DER/X.509 encoder: name-constrained CA and leaf certificates without dependencies |
| [`winlaunch.py`](bypassd/winlaunch.py), [`wintcp.py`](bypassd/wintcp.py) | Win32 through `ctypes`: proxy setting with crash recovery, mapping a socket to its process |
| [`gui/`](bypassd/gui) | A local web UI behind a token, Host check and strict CSP; tray icon without a toolkit |

Tests run on every push, on Linux and on real Windows: unit tests, a simulated name filter in front
of a real site with real browsers, and the installer from install to uninstall. A new version is
released only if they pass.

```bash
python3 -m pytest tests                       # no network needed
BYPASSD_INTEGRATION=1 python3 -m pytest tests # live tests too (pasta, nft, network)
```

## Limits

- Programs that ignore every proxy setting can't be followed on Windows. bypass lists them.
- UDP (games, QUIC) is not touched.
- A filter that reassembles the whole handshake, or blocks by address, is recognised, but splitting
  doesn't get past it.

## Docs

[Usage](USAGE.md) · [How filtering works](docs/HOW-FILTERING-WORKS.md) ·
[Engine reference](bypassd/README.md) · [Desktop app](docs/DESKTOP-APP.md) ·
[Client coverage](bypassd/COVERAGE.md) · [Releasing](docs/RELEASING.md)

## Responsible use

Use it on networks you run or may test, or for your own connections where the rules allow it.
Going around a network's filtering can break its acceptable-use policy; diagnosing doesn't change
anything. MIT licensed.
