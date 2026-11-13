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

For each site, `bypass` tries the cheapest method that works, verifies it, and
remembers the result for an hour:

1. **Direct**: the site works normally (then nothing is changed).
2. **Split**: the network blocks sites by inspecting the start of the encrypted
   connection. `bypass` splits that first message into pieces the inspector
   does not reassemble. The site then answers with its own real certificate,
   at full speed. This is what makes Steam, Krunker, Roblox and
   `api.steampowered.com` work without Tor.
3. **Local relay**: a fallback for sites that refuse the split. Your browser
   or app then trusts `bypass`'s certificate (see Browsers below).
4. **Tor** (only with `--tor`): the last resort, for sites that refuse all of
   the above. Slower, and some sites refuse Tor exits (for example Epic Games
   and minecraft.net).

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
  to such a site: the pieces are sent from outside the private network, where
  they stay separate. Connections that are already open run at full speed,
  and stay open however long they sit idle.
- Tor exits can see the traffic they carry, like any relay; HTTPS keeps the
  content encrypted end to end.

## On Windows

The same commands, with a few differences (see README.md, "Windows"):
`bypass roblox`, `bypass steam`, `bypass chrome`, `bypass on` / `bypass off`.
Settings are in `%APPDATA%\bypassd\config.json`, logs in
`%LOCALAPPDATA%\bypassd\runs`. The browser certificate commands and
`bypass desktop` are Linux-only and not needed on Windows.

## Files

- Settings: `~/.config/bypassd/config.json`
- Logs of the last run: `~/.local/state/bypassd/last-run.log`
- Add `-v` to see the log live: `bypass -v sober`

## When something goes wrong

| Message | Meaning |
|---|---|
| `could not reach: <site>` | Use `bypass --tor ...`, or `bypass block <site> --tunnel` |
| `missing required tools` | `bypass doctor` shows what to install |
| `the local certificate authority was renewed` | You added a site; re-run `bypass trust-browser ...` if you use a browser |
| `Tor did not finish connecting` | Your network may block Tor at that moment; try again |
| `could not reach: <site>` | Try `bypass --tor <program>` for that program; some sites refuse every method except Tor |
| `... is already open outside bypass` | Close that program completely, then run the command again |
| A site loads through `--tor` but shows "access denied" or a captcha | That site refuses Tor itself (seen with Epic Games and minecraft.net); `bypass` cannot fix that |
| `the app rejected the bypass certificate` | Run `bypass trust-browser firefox` (or `chromium`) once |

Bypassing a network's filtering may break its acceptable-use policy. That is
your call.
