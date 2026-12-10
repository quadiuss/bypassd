# bypass — quick guide

`bypass` runs a program so that sites blocked on your network work for it,
without turning on a VPN for the whole computer. Everything else on your
computer is untouched, and nothing changes after the program closes.

## Install (once)

```bash
./install.sh
```

This puts `bypass` in `~/.local/bin` and adds **Sober (bypass)** to your app
launcher. No root needed. Undo with `./install.sh --remove`.

## Everyday use

```bash
bypass <any command> [its arguments]          # run anything through the bypass
bypass <any command> [its arguments] --tor    # only if a site still fails: add a Tor exit
```

Examples:

```bash
bypass sober                 # Roblox
bypass steam                 # Steam client, store, downloads
bypass firefox               # Krunker, and other blocked sites, detected automatically
bypass curl https://krunker.io
```

| You want to… | Run |
|---|---|
| Play Roblox | `bypass sober`, or pick **Sober (bypass)** in your app launcher |
| Use Steam | `bypass steam` |
| Browse blocked sites | close Firefox, then `bypass firefox` |
| See how a site is handled | `bypass check twitch.tv` |
| Check your setup | `bypass doctor` |
| All commands | `bypass help` |

The program runs as you (not root), with its own private network. Close it
normally (or Ctrl-C) and everything `bypass` started stops with it.

### How a blocked site is reached (no Tor needed for most)

For each new site, `bypass` tries every method **at the same time** and uses the
first one that works, usually in a third of a second:

1. **Direct**: the site works normally (then nothing is changed).
2. **Split**: the network blocks sites by inspecting the start of the encrypted
   connection. `bypass` sends that first message in pieces the inspector does
   not reassemble. The site answers with its own real certificate, at full
   speed. This is what makes Steam, Krunker and Roblox work without Tor.
3. **Local relay**: a fallback for sites that refuse the split (Linux).
4. **Tor** (only with `--tor`): the last resort.

Every method that wins is also checked against the public certificate
authorities, so a network that answers with its own certificate (as the campus
network does for some sites) is never chosen.

The answer is remembered **per network** (campus Wi-Fi and home Wi-Fi are kept
apart) for 7 days, and the sites you used before are re-tested in the
background when `bypass` starts, so programs rarely wait at all.

Sites on your list are handled this way automatically. Sites not on the list
are checked once, and handled the same way if the network blocks them.

### Browsers

- **Close the browser first.** If Firefox is already open, `bypass firefox`
  would only open a window in the running copy, which is not bypassed, so
  `bypass` refuses and tells you.
- The browser only needs the bypass certificate for the local-relay fallback,
  which is rare now. If a site shows a certificate warning, run it once: You can also run
  `bypass trust-browser firefox` (or `chromium`) yourself; undo with
  `bypass untrust-browser firefox`. The certificate only works for the sites
  in `bypass hosts`.

## Adding your own sites and apps

```bash
bypass block example.com          # handle example.com and its subdomains
bypass block example.com --tunnel # always send it through Tor (needs --tor)
bypass unblock example.com
bypass hosts                      # what is handled

bypass add-app myapp -- some-program --its-args
bypass add-app myapp --tor -- some-program   # app that always uses Tor
bypass desktop myapp              # add "Myapp (bypass)" to the app launcher
bypass apps
bypass remove-app myapp
```

## How it works, briefly

- Each run gets a private network namespace (a separate network stack), so
  only that program's traffic is redirected. Its own HTTPS goes through a
  local proxy that picks the method per site (see above). Other programs are
  untouched.
- The split method changes only how the start of the connection is sent. The
  site's real certificate reaches your program, so nothing is trusted or
  intercepted, and transfer speed is the normal one (measured: the same as
  an unblocked connection).
- Game traffic (UDP) is never sent through the proxy or Tor.
- A split adds well under a tenth of a second to starting each new connection
  to such a site. Connections that are already open run at full speed, and
  stay open however long they sit idle.
- `bypass --host-net <program>` (Linux) runs the program on the normal network
  instead of a private one; only its HTTPS goes through bypass, through the
  `HTTPS_PROXY` variable. Use it to test whether a problem comes from the
  private network (for example game traffic after a Roblox server hop).
- After a Roblox run, bypass says how many game servers you joined and
  whether any connection was lost. If one was, run once with
  `bypass --debug-net sober`: the next lost connection is then reported as
  either "pasta dropped packets" (bypass's private network is at fault) or
  "the server's packets stopped before reaching this PC" (campus network or
  Roblox). Logs stay in `~/.local/state/bypassd/runs/`.
- Tor exits can see the traffic they carry, like any relay; HTTPS keeps the
  content encrypted end to end.

## On Windows

**Use the Bypass app** (Start menu > Bypass, after running the installer):

1. **Click an app** (Steam, Roblox, Chrome, Edge, Firefox, Brave). It opens through Bypass.
   For any other program, click **Add an app** once: it gets its own tile.
2. **Running** at the top shows how it is really connecting, from what its connections did:
   *Checking connection* until the app makes its first connection, then *Connected*, *Using
   an alternative connection* (blocked sites go through the split, relay or Tor) or
   *Connection problems*. The arrow opens the details and the live log.
3. **Stop** (or just close the app) when you are done: Bypass asks the app to close (Steam as
   Steam > Exit) and puts back anything it changed.

- **Already open?** Steam starts with Windows and Edge keeps running in the background, so a
  new window would bypass nothing. Bypass says so and offers to restart the app through
  Bypass; browsers come back with their tabs.
- **All apps** (the switch under the tiles) turns on the Windows proxy setting, so every app
  that follows it uses Bypass: Ubisoft Connect, launchers, apps you start yourself. Apps that
  were already open keep their old connections: Bypass names them; restart them.
  **Microsoft Store apps** (Store, Xbox, Mail, Netflix...) are isolated by Windows and go
  offline while All apps is on, unless you allow them once in Settings (Windows asks for
  administrator permission; Undo, or uninstalling Bypass, puts it back).
- Steam, Roblox, Firefox and most programs you add use the **Windows proxy setting** too
  (other apps that follow it go through Bypass meanwhile); Bypass asks you the first time.
- **Hints** appear on a running app when Bypass can tell what would help, for example the
  Ubisoft fix when Ubisoft's server is unreachable.
- **Help** has *Check now* (setup checks plus a connection test to Steam, Roblox and an
  ordinary site), **Restore Windows proxy settings** if a session was killed, a shareable
  report (saved in Downloads) and the activity log.

The `bypass` command does the same from a terminal, with a few differences (see README.md, "Windows"):
`bypass roblox`, `bypass steam`, `bypass chrome`, `bypass on` / `bypass off`.
Settings are in `%APPDATA%\bypassd\config.json`, logs in
`%LOCALAPPDATA%\bypassd\runs`. The browser certificate commands and
`bypass desktop` are Linux-only and not needed on Windows.

- **Steam is already open** (it starts with Windows by default): `bypass --restart steam`
  asks it to exit, the same as Steam menu > Exit (it is never killed, so a download
  in progress is safe), waits up to a minute, then reopens it through bypass.
- **Start Steam through bypass at sign-in:** `bypass autostart steam` replaces Steam's
  own "start with Windows" entry; `bypass autostart --off` (or uninstalling bypass)
  puts the original back. If Steam rewrites its entry, `bypass doctor` says so.
- **Ubisoft Connect (and Trackmania, Assassin's Creed, ... through it):** the campus network
  intercepts Ubisoft's main connection (`dmx.upc.ubisoft.com`) and shows its own certificate,
  which Ubisoft Connect rightly refuses ("Demux connection is not set up"). Turn on the relay
  for that one site, once:

      bypass block dmx.upc.ubisoft.com --relay

  Windows asks whether to install a certificate called "bypass relay CA (this PC only)": click
  Yes. Then start Ubisoft Connect through bypass (`bypass on`, or `bypass steam` for a Ubisoft
  game on Steam). What this does: bypass makes a certificate authority on your PC that can
  only vouch for the sites you list (X.509 name constraints, which Windows enforces), ends
  Ubisoft Connect's encrypted connection on your PC, and connects to Ubisoft's real server
  itself, checking Ubisoft's real certificate. bypass can therefore read that one site's
  traffic on your PC; nothing is sent anywhere else. `bypass relay` lists the relay sites;
  `bypass relay --off` (or uninstalling bypass) removes them and the certificate.
- **Bloxstrap / Fishstrap** are started with `-player`, so Roblox opens directly instead
  of their settings window. bypass stays on while Roblox updates itself and restarts.

## Files

- Settings: `~/.config/bypassd/config.json`
- Logs of the last run: `~/.local/state/bypassd/last-run.log`
- Add `-v` to see the log live: `bypass -v sober`

## When something goes wrong

`bypass report` writes one zip with the recent logs, the settings and the apps' own logs
(Steam, Roblox, Bloxstrap, Ubisoft Connect, Sober). Your user name, SteamID, e-mail
addresses and login tokens are removed; bypass never sends it anywhere. Look through it,
then share it with whoever helps you. On Windows it also lists programs that connected to
the web around bypass.

| Message | Meaning |
|---|---|
| `could not reach: <site>` | Use `bypass --tor ...`, or `bypass block <site> --tunnel` |
| `missing required tools` | `bypass doctor` shows what to install |
| `the local certificate authority was renewed` | You added a site; re-run `bypass trust-browser ...` if you use a browser |
| `Tor did not finish connecting` | Your network may block Tor at that moment; try again |
| `could not reach: <site>` | Try `bypass --tor <program>` for that program; some sites refuse every method except Tor |
| `... is already open outside bypass` | Close that program completely, then run the command again (Steam on Windows: `bypass --restart steam`) |
| A site loads through `--tor` but shows "access denied" or a captcha | That site refuses Tor itself (seen with Epic Games and minecraft.net); `bypass` cannot fix that |
| `the app rejected the bypass certificate` | Run `bypass trust-browser firefox` (or `chromium`) once |

Bypassing a network's filtering may break its acceptable-use policy. That is
your call.
