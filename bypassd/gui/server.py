"""The desktop app's backend: a small HTTP server on 127.0.0.1 that serves the page and a
JSON API, and owns the app sessions.

Only the page this process opened can use the API: every call must carry a random token that
is handed to the window in the URL fragment (never sent over the network), the Host header must
name this server exactly (no DNS rebinding), and POST bodies must be JSON (no plain form posts
from other sites). Static files carry a strict Content-Security-Policy.
"""
import hashlib
import json
import os
import re
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .. import __version__, winlaunch
from . import catalog, checks, desktop, icons
from .prefs import Prefs
from .sessions import Manager

IS_WINDOWS = sys.platform == "win32"


def static_file(name):
    """A file of the page; read through importlib so it also works from the Linux .pyz."""
    from importlib import resources
    return (resources.files("bypassd.gui") / "static" / name).read_bytes()


TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".ico": "image/x-icon",
         ".png": "image/png"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

EVERYTHING = {"id": "everything", "name": "All apps", "path": None,
              "key": "@everything", "scope": "system",
              "scope_text": "Turns Bypass on for every app that follows the Windows proxy setting, "
                            "including apps you start yourself (for example Ubisoft Connect). It stays "
                            "on until you press Stop, and your own setting is put back then."}
RELAY_SITE = "dmx.upc.ubisoft.com"
UBISOFT = ("ubisoft.com", "ubi.com", "ubisoftconnect.com", "ubisoft.org")


def custom_id(path, args):
    return "c-" + hashlib.sha1(f"{path}\0{args}".encode()).hexdigest()[:10]


def split_args(text):
    """Arguments typed by the user, Windows style: spaces separate, double quotes group."""
    if not text:
        return []
    if not isinstance(text, str) or len(text) > 2000 or "\0" in text:
        raise ValueError("Those options aren't valid.")
    return [a if a is not None else b for a, b in
            ((m.group(1), m.group(2)) for m in re.finditer(r'"([^"]*)"|(\S+)', text))]


class Job:
    """A slow action (checks, test, report, relay) run in the background; the page polls."""

    def __init__(self):
        self.running, self.result, self.error, self.finished = False, None, None, None

    def start(self, fn):
        if self.running:
            return False
        self.running, self.error = True, None

        def run():
            try:
                self.result = fn()
            except Exception as e:      # noqa: BLE001 - shown to the user, never fatal
                self.error = f"{type(e).__name__}: {e}"
            finally:
                self.running, self.finished = False, time.time()

        threading.Thread(target=run, daemon=True).start()
        return True

    def to_dict(self):
        return {"running": self.running, "result": self.result, "error": self.error,
                "finished": self.finished}


class App:
    def __init__(self, sd, cfg_path, prefs_path, reg=None, extra_flags=None):
        from .. import cli
        self.sd, self.reg = sd, reg
        os.makedirs(sd, exist_ok=True)
        self.cfg_path = cli.ensure_config(cfg_path)      # created with the defaults if missing
        self.prefs = Prefs(prefs_path)
        self.manager = Manager(sd)
        self.manager.after_force = self._after_force
        self.extra_flags = list(extra_flags or [])
        self.jobs = {k: Job() for k in ("checks", "test", "report", "relay", "browse", "store")}
        self.reports = set()
        self._catalog, self._catalog_at = [], 0
        self._pending_recent = {}
        self.quit_event = threading.Event()
        self.window = None
        self.url = None                 # with the token: tests and --no-window only
        self.base, self.token = None, None
        self.nonces = set()

    def note(self, level, text):
        self.manager.note(level, text)

    def _after_force(self):
        if checks.restore_proxy(self.sd, self.reg) == "restored":
            self.note("warn", "Restored the Windows proxy setting left by a session that was ended.")

    def catalog(self):
        if time.time() - self._catalog_at > 20:
            self._catalog = catalog.installed()
            self._catalog_at = time.time()
        return self._catalog

    def windows_like(self):
        return IS_WINDOWS or self.reg is not None

    def tiles(self, sessions):
        """The app tiles: the known apps found on this PC, then the apps the user added."""
        out = []
        for a in self.catalog():
            out.append({**a, "kind": "known", "args": ""})
        known_paths = {a["path"] for a in out}
        for r in self.prefs["recent"]:
            if r.get("app_id") or not r.get("path") or r["path"] in known_paths and not r.get("args"):
                continue
            name, path, args = r.get("name") or catalog.friendly_name(r["path"]), r["path"], r.get("args") or ""
            out.append({"id": custom_id(path, args), "name": name, "path": path, "args": args,
                        "kind": "custom", "key": catalog.app_key(path),
                        "missing": not os.path.isfile(path), **catalog.describe(name, path)})
        live = {s["key"]: s for s in sessions if s["phase"] != "done"}
        for t in out:
            s = live.get(t.get("key"))
            t["session"] = s["id"] if s else None
            t["icon"] = f"/icon/{t['id']}.png" if IS_WINDOWS and t.get("path") else None
        self._tiles = {t["id"]: t for t in out}
        return out

    def hints(self, d):
        """Suggestions for one session, from what its proxy and connection list show."""
        out = []
        if any(h.endswith(UBISOFT) for h in d.get("failed_hosts", [])) and self.windows_like():
            relay = self.relay_state() or {}
            if relay.get("status") != "ok":
                out.append({"text": "Ubisoft Connect can't reach its server on this network. The "
                                    "Ubisoft fix solves that.", "action": "relay_on",
                            "label": "Turn on the Ubisoft fix"})
        around = [a for a in d.get("around") or [] if a.lower() != (d.get("name") or "").lower()]
        if around and d["phase"] != "done":
            names = ", ".join(around[:3]) + (" and others" if len(around) > 3 else "")
            out.append({"text": f"{names} still connect{'s' if len(around) == 1 else ''} directly. "
                                "Apps that were open before you started Bypass keep their old "
                                "connections: restart them to use Bypass."})
        return out

    # ------------------------------------------------------------------ state

    _relay, _relay_at = None, 0

    def relay_state(self):
        """Relay sites and whether Windows trusts the certificate (certutil: cached 30 s)."""
        if not IS_WINDOWS:
            return None
        job = self.jobs["relay"]
        if self._relay is None or (not job.running and (time.time() - self._relay_at > 30
                                                        or (job.finished or 0) > self._relay_at)):
            from .. import winrelay
            from ..policy import load_config
            sites = winrelay.relay_domains(load_config(self.cfg_path))
            self._relay = {"sites": sites,
                           "status": winrelay.status(self.sd, domains=sites) if sites else "off"}
            self._relay_at = time.time()
        return self._relay

    def state(self):
        self.last_poll = time.time()
        p = self.prefs.data
        sessions = self.manager.list()
        for d in sessions:
            d["hints"] = self.hints(d)
            entry = self._pending_recent.get(d["id"])
            if entry and (d["phase"] == "running" or d.get("state", {}).get("level") == "stopped"):
                self.prefs.add_recent(entry)
            if entry and d["phase"] in ("running", "done"):
                self._pending_recent.pop(d["id"], None)
        return {
            "version": __version__, "platform": "windows" if IS_WINDOWS else sys.platform,
            "sessions": sessions,
            "apps": self.tiles(sessions),
            "all_apps": ({"available": True,
                          "session": next((s["id"] for s in sessions if s["hold"] and s["phase"] != "done"), None),
                          # a single app that uses the Windows proxy setting turns it on for all
                          "via": next((s["name"] for s in sessions if not s["hold"] and s["phase"] != "done"
                                       and s["scope"] == "system"), None)}
                         if self.windows_like() else {"available": False}),
            "nav": self.nav,
            "prefs": {k: p[k] for k in ("theme", "remember_recent", "tor", "first_run_done")},
            "tor_available": checks.tor_available(),
            "leftover_proxy": checks.leftover_proxy(self.sd, self.reg),
            "signin": desktop.signin_get(self.reg) if (IS_WINDOWS or self.reg is not None) else None,
            "steam_autostart": (winlaunch.autostart_status(self.sd, self.reg) != "off")
            if (IS_WINDOWS or self.reg is not None) and any(a["id"] == "steam" for a in self.catalog())
            else None,
            "relay": self.relay_state(),
            "store_apps": self.store_state(),
            "jobs": {k: j.to_dict() for k, j in self.jobs.items()},
            "activity": list(self.manager.activity)[-60:],
            "windowed": self.window is not None,
        }

    # ------------------------------------------------------------------ actions

    def act(self, action, body):
        fn = getattr(self, "do_" + action.replace("-", "_"), None)
        if fn is None:
            raise LookupError(action)
        return fn(body) or {}

    def do_start(self, b):
        app_id, path = b.get("app_id"), b.get("path")
        tile = (getattr(self, "_tiles", None) or {}).get(app_id) if app_id else None
        if tile and tile["kind"] == "custom":
            app_id, path = None, tile["path"]
            b = {**b, "args": b.get("args") if b.get("args") is not None else tile["args"],
                 "name": tile["name"]}
        args = split_args(b.get("args") or "")
        use_system = bool(b.get("use_system"))
        known = next((a for a in self.catalog() if a["id"] == app_id), None) if app_id else None
        if app_id == "everything":
            known = dict(EVERYTHING)
        elif app_id and not known:
            return {"error": "That app isn't available any more."}
        if known and known["id"] == "everything":
            spec = {"name": "All apps", "app_id": "everything", "key": "@everything", "hold": True,
                    "scope": "system", "args": []}
            scope_text = known["scope_text"]
        else:
            if known:
                name, path, cmd = known["name"], known["path"], list(known["cmd"])
            else:
                why = catalog.validate_path(path)
                if why:
                    return {"error": why}
                path = os.path.abspath(path)
                name, cmd = (b.get("name") or catalog.friendly_name(path))[:40], [path]
            info = catalog.describe(name, path, use_system)
            scope_text = info["scope_text"]
            # "system": pass --system (the user chose it); known apps such as Steam use the
            # Windows proxy setting by themselves. "scope" is what the user is told either way.
            spec = {"name": name, "app_id": known["id"] if known else None, "path": path,
                    "cmd": cmd + args, "args": args, "key": catalog.app_key(path),
                    "system": use_system or (not known and catalog.gui_program(path)),
                    "scope": info["scope"]}
        is_system = spec.get("hold") or spec.get("scope") == "system"
        if is_system and not b.get("consent") and spec["key"] not in self.prefs["system_ok"]:
            if spec.get("hold") and (self.store_state() or {}).get("status") in ("off", "partly"):
                scope_text += (" Microsoft Store apps (Store, Xbox, Mail...) can't reach it until you "
                               "allow them in Settings; until then they may go offline while it's on.")
            return {"need_consent": True, "name": spec["name"], "scope_text": scope_text,
                    "key": spec["key"]}
        if is_system and b.get("remember"):
            self.prefs.allow_system(spec["key"])
        hold = next((x for x in self.manager.running() if x.spec.get("hold")), None)
        if hold and is_system and not spec.get("hold"):
            return self.open_under_all_apps(spec)
        if b.get("restart"):
            spec["restart"] = True
        elif not spec.get("hold"):
            why = self.manager.conflict(spec)
            if why:
                return {"error": why}
            open_already = self.already_open(spec["key"])
            if open_already:
                return {"need_restart": True, "name": spec["name"], "key": spec["key"],
                        "text": open_already, "consent": bool(b.get("consent"))}
        if self.prefs["tor"] and checks.tor_available():
            spec["tor"] = True
        spec["extra_flags"] = self.extra_flags
        try:
            s = self.manager.start(spec)
        except ValueError as e:
            return {"error": str(e)}
        if not spec.get("hold"):
            # Remembered once the program has really started (not a file that isn't a program).
            self._pending_recent[s.id] = {"name": spec["name"], "app_id": spec.get("app_id"),
                                          "path": spec.get("path"), "args": b.get("args") or ""}
        return {"session": s.id}

    def open_under_all_apps(self, spec):
        """All apps is on: the Windows proxy setting already points at Bypass, so an app that
        follows it only needs to be opened."""
        if self.already_open(spec["key"]):
            return {"error": f"{spec['name']} is already open. It uses Bypass through All apps; if it "
                             "was open before All apps was turned on, close it and open it again."}
        import subprocess
        try:
            cmd = winlaunch.resolve_cmd(spec["cmd"])
            subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, creationflags=0x00000008 if IS_WINDOWS else 0)
        except (OSError, SystemExit) as e:
            return {"error": f"{spec['name']} couldn't be opened ({e})."}
        self.note("info", f"Opened {spec['name']}; it uses Bypass through All apps.")
        return {"launched": True, "note": f"{spec['name']} opened. It uses Bypass through All apps."}

    def already_open(self, key):
        """Why this app must be restarted to use Bypass (it is open already), or None."""
        if not IS_WINDOWS or key not in winlaunch.SINGLE_INSTANCE:
            return None
        try:
            if not winlaunch.other_instances(key):
                return None
        except OSError:
            return None
        name = winlaunch.SINGLE_INSTANCE[key]
        if key == "steam.exe":
            return ("Steam is already open (it starts with Windows). Bypass will close it the way "
                    "Steam > Exit does, then open it again through Bypass. Downloads continue after.")
        if key in winlaunch.CHROMIUM:
            return (f"{name} is already open (Windows can keep it running in the background). "
                    f"Bypass will close it and open it again through Bypass, with your tabs.")
        return f"{name} is already open. Bypass will close it and open it again through Bypass."

    def window_url(self):
        """The address a new window opens: a one-time code, not the token. A browser's command
        line can be read by other programs (on Linux by other users); the page swaps the code
        for the token once (POST /api/hello), and the code is useless after that."""
        nonce = secrets.token_urlsafe(18)
        self.nonces.add(nonce)
        return f"{self.base}/#n={nonce}"

    def hello(self, nonce):
        if isinstance(nonce, str) and nonce in self.nonces:
            self.nonces.discard(nonce)
            return self.token
        return None

    def do_navigate(self, b):
        """Show a screen of the app (a second start from the Start menu, and the tests)."""
        if b.get("view") in ("home", "settings", "help"):
            self.nav = {"view": b["view"], "seq": (self.nav or {}).get("seq", 0) + 1}

    nav = None

    def icon(self, tile_id):
        """PNG of a tile's program icon (cached), or None."""
        cache = self.__dict__.setdefault("_icons", {})
        t = (getattr(self, "_tiles", None) or {}).get(tile_id)
        if not t or not t.get("path"):
            return None                 # only the tiles on screen: nothing to probe or to fill
        if tile_id not in cache:
            cache[tile_id] = icons.exe_icon_png(t["path"])
        return cache[tile_id]

    def do_stop(self, b):
        try:
            self.manager.stop(b.get("id"))
        except KeyError:
            return {"error": "That session has already ended."}

    def do_dismiss(self, b):
        self.manager.forget(b.get("id"))

    def do_restore_proxy(self, _b):
        r = checks.restore_proxy(self.sd, self.reg)
        if r == "restored":
            self.note("info", "Restored the Windows proxy setting.")
        return {"result": r}

    def do_prefs(self, b):
        allowed = {k: b[k] for k in ("theme", "remember_recent", "tor", "first_run_done") if k in b}
        if allowed.get("tor") and not checks.tor_available():
            return {"error": "Tor isn't installed on this PC."}
        try:
            self.prefs.set(**allowed)
        except (KeyError, ValueError):
            return {"error": "That setting isn't valid."}

    def do_signin(self, b):
        desktop.signin_set(bool(b.get("on")), self.reg)

    def do_steam_autostart(self, b):
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            if b.get("on", True):
                winlaunch.autostart_on("steam", self.sd, self.reg)
            else:
                winlaunch.autostart_off(self.sd, self.reg, quiet=True)
        self.note("info", "Steam will start through Bypass when you sign in." if b.get("on", True)
                  else "Steam starts on its own again when you sign in.")

    def do_remove_recent(self, b):
        t = (getattr(self, "_tiles", None) or {}).get(b.get("id"))
        if t and t["kind"] == "custom":
            self.prefs.remove_recent(t["path"], t["args"])
        elif b.get("path"):
            self.prefs.remove_recent(b.get("path"), b.get("args") or "")

    def do_add_app(self, b):
        """Add a program as a tile (after Browse), without starting it."""
        path = b.get("path")
        why = catalog.validate_path(path)
        if why:
            return {"error": why}
        path = os.path.abspath(path)
        known = next((a for a in self.catalog() if a["path"] and os.path.normcase(a["path"]) == os.path.normcase(path)), None)
        if known and not b.get("args"):
            return {"id": known["id"], "known": True}       # it already has a tile
        try:
            split_args(b.get("args") or "")
        except ValueError as e:
            return {"error": str(e)}
        self.prefs.add_recent({"name": (b.get("name") or "").strip()[:40] or catalog.friendly_name(path),
                               "app_id": None, "path": path, "args": b.get("args") or ""}, force=True)
        return {"id": custom_id(path, b.get("args") or "")}

    def do_browse(self, _b):
        def pick():
            path = desktop.choose_program()
            if path is None:
                return {"unavailable": True}
            if not path:
                return {"cancelled": True}
            why = catalog.validate_path(path)
            return {"path": path, "name": catalog.friendly_name(path), "error": why,
                    **(catalog.describe(catalog.friendly_name(path), path) if not why else {})}
        self.jobs["browse"].result = None
        self.jobs["browse"].start(pick)

    def do_describe(self, b):
        """Scope of a typed path (the page shows it before Start)."""
        path = b.get("path")
        why = catalog.validate_path(path)
        if why:
            return {"error": why}
        name = catalog.friendly_name(path)
        return {"name": name, **catalog.describe(name, path, bool(b.get("use_system")))}

    def do_checks(self, _b):
        self.jobs["checks"].start(lambda: checks.run_checks(self.sd, self.cfg_path, __version__, self.reg))

    def do_test(self, _b):
        def run():
            results, log = checks.connection_test(self.cfg_path, self.sd)
            good = sum(r["ok"] for r in results)
            self.note("info" if good == len(results) else "warn",
                      f"Connection test: {good} of {len(results)} sites work.")
            return {"sites": results, "log": log}
        self.jobs["test"].start(run)

    def do_report(self, _b):
        def run():
            from .. import report
            out = os.path.join(os.path.expanduser("~"), "Downloads")
            if not os.path.isdir(out):
                out = None
            if IS_WINDOWS:
                doctor = lambda: winlaunch.doctor(self.cfg_path)          # noqa: E731
            else:
                import argparse
                from .. import cli
                doctor = lambda: cli.cmd_doctor(argparse.Namespace(config=self.cfg_path))  # noqa: E731
            path, summary = report.build(self.sd, self.cfg_path, doctor=doctor, out_dir=out)
            self.reports.add(path)
            self.note("info", f"Saved a diagnostic report: {os.path.basename(path)}")
            return {"path": path, "name": os.path.basename(path), "folder": os.path.dirname(path)}
        self.jobs["report"].start(run)

    def do_reveal(self, b):
        if b.get("path") not in self.reports:
            return {"error": "Unknown file."}
        desktop.reveal(b["path"])

    def do_open_link(self, b):
        if not desktop.open_link(b.get("name")):
            return {"error": "Unknown link."}

    _store, _store_at, _store_busy = None, 0, False

    def store_dir(self):
        return os.path.dirname(self.cfg_path)       # kept on uninstall, unlike the state folder

    def store_state(self):
        """Whether Microsoft Store apps may reach Bypass. Refreshed in the background (it runs
        CheckNetIsolation), every 5 minutes and after the Allow/Undo job."""
        if not IS_WINDOWS:
            return None
        job = self.jobs["store"]
        due = (time.time() - self._store_at > 300 or (job.finished or 0) > self._store_at)
        if due and not job.running and not self._store_busy:
            self._store_busy, self._store_at = True, time.time()

            def refresh():
                from .. import winstore
                try:
                    self._store = winstore.status(self.store_dir())
                except OSError:
                    pass
                finally:
                    self._store_busy = False
            threading.Thread(target=refresh, daemon=True).start()
        return self._store

    def do_store_apps(self, b):
        """Let Microsoft Store apps reach Bypass (Windows asks for administrator permission)."""
        if not IS_WINDOWS:
            return {"error": "Only needed on Windows."}
        on = bool(b.get("on"))

        def run():
            from .. import winstore
            r = winstore.allow(self.store_dir()) if on else winstore.undo(self.store_dir())
            self.note("info" if r in ("allowed", "off", "nothing") else "warn", {
                "allowed": "Microsoft Store apps can now use Bypass.",
                "off": "Microsoft Store apps are isolated again.",
                "nothing": "Bypass hadn't changed anything for Store apps; nothing to undo.",
                "declined": "Windows' permission prompt was declined; nothing changed.",
                "failed": "Windows didn't accept every change."}[r])
            return {"result": r}
        self.jobs["store"].start(run)

    def do_relay(self, b):
        """Turn the Ubisoft relay on (Windows asks to trust the certificate) or off."""
        if not IS_WINDOWS:
            return {"error": "The local relay is only needed on Windows."}
        on = bool(b.get("on"))

        def run():
            import contextlib
            import io
            from .. import cli, winrelay
            path = cli.default_config(self.cfg_path)
            cfg = cli.raw_config(path)
            rules = [r for r in cfg.get("rules", []) if r.get("suffix") != RELAY_SITE]
            if on:
                rules.append({"suffix": RELAY_SITE, "mode": "decoy"})
            cfg["rules"] = rules
            cli.save_config(path, cfg)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                st = winrelay.ensure(self.sd, winrelay.relay_domains(cfg), out=print)
            if on and st == "ok":
                self.note("info", "The local relay for Ubisoft Connect is on.")
            elif on:
                self.note("warn", "The relay certificate wasn't installed, so the relay is off.")
                cfg["rules"] = [r for r in cfg["rules"] if r.get("suffix") != RELAY_SITE]
                cli.save_config(path, cfg)
            else:
                self.note("info", "The local relay is off and its certificate was removed."
                          if st == "off" else "The relay certificate could not be removed.")
            return {"status": st, "output": buf.getvalue()}
        self.jobs["relay"].start(run)

    def do_quit(self, b):
        threading.Thread(target=self.shutdown, args=(bool(b.get("stop_sessions", True)),),
                         daemon=True).start()

    def do_show(self, _b):
        """A second start of the app (Start menu) shows another window of this one."""
        if self.base:
            win = desktop.open_window(self.window_url(), os.path.join(self.sd, "gui-window"))
            if self.window is None and win is not None:
                self.window = win
                threading.Thread(target=self._watch_window, daemon=True).start()

    # ------------------------------------------------------------------ life cycle

    def shutdown(self, stop_sessions=True):
        if stop_sessions and self.manager.running():
            self.note("info", "Closing Bypass: stopping the running apps first.")
            self.manager.stop_all()
        win, self.window = self.window, None
        if win is not None and win.poll() is None:
            win.terminate()             # the app's own window (its own browser profile)
        self.quit_event.set()

    def do_bye(self, _b):
        """The page is going away (window closed, or reloaded)."""
        self.bye_at = time.time()

    last_poll = 0.0
    bye_at = None

    def window_closed(self, now=None):
        """The window process ended, and the page said goodbye (or stopped asking for news:
        a minimised window still asks once a minute). A browser may hand a window over to
        another of its processes, so the process alone does not prove the window is gone."""
        now = now or time.time()
        if self.bye_at and self.bye_at >= self.last_poll - 0.5 and now - self.bye_at > 2:
            return True
        return now - self.last_poll > 90

    def _watch_window(self):
        win = self.window
        while win is not None and win.poll() is None:
            time.sleep(1)
        while not self.quit_event.is_set() and not self.window_closed():
            time.sleep(1)
        # The window was closed. The page warned first if apps were still running.
        self.shutdown(stop_sessions=True)


# ---------------------------------------------------------------------------- HTTP

def make_handler(app, token, host_ok):
    class Handler(BaseHTTPRequestHandler):
        server_version = "bypass"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json", extra=None):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            if "Cache-Control" not in (extra or {}):
                self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _allowed(self, api):
            if self.headers.get("Host") not in host_ok:
                return False
            if api and not secrets.compare_digest(self.headers.get("X-Bypass-Token", ""), token):
                return False
            return True

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path.startswith("/api/"):
                if not self._allowed(True):
                    return self._send(403, {"error": "forbidden"})
                if path == "/api/state":
                    try:
                        return self._send(200, app.state())
                    except Exception as e:  # noqa: BLE001 - the page shows it and keeps polling
                        return self._send(500, {"error": f"{type(e).__name__}: {e}"})
                if path == "/api/ping":
                    return self._send(200, {"ok": True, "pid": os.getpid()})
                return self._send(404, {"error": "not found"})
            if not self._allowed(False):
                return self._send(403, b"forbidden", "text/plain")
            m = re.fullmatch(r"/icon/([\w-]{1,40})\.png", path)
            if m:
                data = app.icon(m.group(1))
                if not data:
                    return self._send(404, b"no icon", "text/plain")
                return self._send(200, data, "image/png", {"Cache-Control": "max-age=3600",
                                                            "Cross-Origin-Resource-Policy": "same-origin"})
            name = "index.html" if path in ("/", "/index.html") else path.lstrip("/")
            if not re.fullmatch(r"[a-z0-9-]+\.(?:html|css|js|svg|ico)", name):
                return self._send(404, b"not found", "text/plain")
            try:
                data = static_file(name)
            except OSError:
                return self._send(404, b"not found", "text/plain")
            self._send(200, data, TYPES[os.path.splitext(name)[1]],
                       {"Content-Security-Policy": CSP, "X-Frame-Options": "DENY"})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            if path == "/api/hello" and self._allowed(False):
                # The window's one-time code for the token (the only call without the token).
                if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                    return self._send(415, {"error": "json only"})
                try:
                    n = min(int(self.headers.get("Content-Length") or 0), 4096)
                    body = json.loads(self.rfile.read(n) or b"{}")
                    tok = app.hello(body.get("nonce")) if isinstance(body, dict) else None
                except ValueError:
                    tok = None
                return self._send(200, {"token": tok}) if tok else self._send(403, {"error": "forbidden"})
            if not path.startswith("/api/") or not self._allowed(True):
                return self._send(403, {"error": "forbidden"})
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                return self._send(415, {"error": "json only"})
            try:
                n = min(int(self.headers.get("Content-Length") or 0), 64 * 1024)
                body = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                return self._send(400, {"error": "bad request"})
            try:
                return self._send(200, app.act(path[5:], body))
            except LookupError:
                return self._send(404, {"error": "unknown action"})
            except Exception as e:      # noqa: BLE001 - one failed action never stops the app
                app.note("error", f"Something went wrong ({type(e).__name__}).")
                return self._send(500, {"error": f"Something went wrong: {e}"})

    return Handler


def serve(app, port=0):
    token = secrets.token_urlsafe(24)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), None)
    port = httpd.server_address[1]
    httpd.RequestHandlerClass = make_handler(app, token, {f"127.0.0.1:{port}"})
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    app.base, app.token = f"http://127.0.0.1:{port}", token
    app.url = f"{app.base}/#k={token}"
    return httpd, port, token
