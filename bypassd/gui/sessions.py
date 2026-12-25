"""App sessions for the desktop app.

Each session is an ordinary bypass command (`python -m bypassd ... -- <program>`) in its own
process, linked to the app by two files (see bypassd.sessionlink). So the desktop app never
duplicates the networking code, the command line stays the single source of behaviour, and a
crash of the app leaves running sessions intact: the next start of the app finds them again.

What the app shows as the connection state comes only from what the session's proxy actually
did (its log), never from the program having started.
"""
import collections
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time

from ..sessionlink import read_status

IS_WINDOWS = sys.platform == "win32"
NO_WINDOW = 0x08000000 if IS_WINDOWS else 0
NEW_GROUP = 0x00000200 if IS_WINDOWS else 0


# ---------------------------------------------------------------------------- proxy log

_LINE = re.compile(r"^\d\d:\d\d:\d\d \[bypassd\] (.*)$")
_ROUTE = re.compile(r"^(\S+?):\d+ -> (passthrough|split|decoy|tunnel|plain http)\b(?! now uses)")
_UNRESOLVED = re.compile(r"^(\S+?):\d+ cannot resolve ")
_FAIL = re.compile(r"^(\S+?):(?:\d+)?:? ?(?:unreachable|connect failed|relay refused|untrusted-cert)")
METHOD = {"passthrough": "direct", "plain http": "direct", "split": "alternative",
          "decoy": "relay", "tunnel": "tor"}
METHOD_WORDS = {"direct": "direct", "alternative": "alternative route",
                "relay": "local relay", "tor": "Tor"}


class LogWatch:
    """Follows a session's proxy.log and keeps what the app shows."""

    def __init__(self, path=None, clock=time.time):
        self.path, self.clock = path, clock
        self.offset = 0
        self.partial = ""
        self.counts = collections.Counter()
        self.failed = 0
        self.events = collections.deque(maxlen=400)      # (time, ok, method or None, host)
        self.lines = collections.deque(maxlen=400)
        self.unverified = collections.deque(maxlen=60)   # (time, host): no trusted certificate
        self.unresolved = collections.deque(maxlen=60)   # (time, host): no address found

    def feed(self, text):
        now = self.clock()
        text = self.partial + text
        *full, self.partial = text.split("\n")
        for raw in full:
            raw = raw.rstrip("\r")
            if not raw:
                continue
            self.lines.append(raw)
            m = _LINE.match(raw)
            msg = m.group(1) if m else raw
            r = _ROUTE.match(msg)
            if r:
                method = METHOD[r.group(2)]
                self.counts[method] += 1
                self.events.append((now, True, method, r.group(1)))
                if "(own CA" in msg or "(unverified" in msg:
                    self.unverified.append((now, r.group(1)))
                continue
            u = _UNRESOLVED.match(msg)
            if u:
                self.unresolved.append((now, u.group(1)))
                continue
            f = _FAIL.match(msg)
            if f:
                self.failed += 1
                self._cancel_success(f.group(1), now)
                self.events.append((now, False, None, f.group(1)))

    def _cancel_success(self, host, now):
        """The proxy logs a connection when it routes it, and again if it then fails: that
        connection did not work, so it no longer counts as one that did."""
        for i in range(len(self.events) - 1, max(-1, len(self.events) - 40), -1):
            t, ok, method, h = self.events[i]
            if h == host and ok and now - t < 30:
                self.events[i] = (t, None, method, h)     # None: routed, then failed
                if self.counts[method] > 0:
                    self.counts[method] -= 1
                return

    def poll(self):
        if not self.path:
            return
        try:
            with open(self.path, encoding="utf-8", errors="replace") as fh:
                fh.seek(self.offset)
                data = fh.read()
                self.offset = fh.tell()
        except OSError:
            return
        if data:
            self.feed(data)

    def unverified_hosts(self, window=300):
        now = self.clock()
        return list(dict.fromkeys(h for t, h in reversed(self.unverified) if now - t < window))[:12]

    def offline(self, window=45):
        """Several different sites have no address and nothing works: no internet, or a Wi-Fi
        that wants a sign-in first."""
        now = self.clock()
        names = {h for t, h in self.unresolved if now - t < window and not h.endswith(".invalid")}
        return len(names) >= 3 and not any(e[1] and now - e[0] < window for e in self.events)

    def failed_hosts(self, window=300):
        """Sites that failed in the last `window` seconds, most recent first."""
        now = self.clock()
        out = []
        for t, ok, _m, host in reversed(self.events):
            if ok is False and now - t < window and host not in out:
                out.append(host)
        return out[:12]

    def state(self, app_name, waited, app_only=True):
        """(level, label, detail) in plain words."""
        now = self.clock()
        recent = [e for e in self.events if now - e[0] < 120]
        ok = [e for e in recent if e[1]]
        bad = [e for e in recent if e[1] is False]
        total = sum(self.counts.values())
        if self.offline():
            return ("offline", "No internet connection",
                    "No website can be found. Check the Wi-Fi; on some networks you may need to "
                    "sign in first.")
        if not total and self.failed:
            hosts = sorted({e[3] for e in self.events if e[1] is False})[:3]
            return ("problem", "Connection problems",
                    f"Nothing has connected yet; {self.failed} connection{'s' if self.failed != 1 else ''} "
                    f"failed ({', '.join(hosts)}).")
        if not total and not self.failed:
            hint = ""
            if waited > 45 and app_only:
                hint = (f" Nothing has connected yet. If {app_name} is open and still offline, it may "
                        "ignore per-app settings: stop it and start it with \"Use the Windows proxy "
                        "setting\" under Options.")
            return "checking", "Checking connection", f"Waiting for {app_name} to connect.{hint}"
        if bad and len(bad) >= max(3, len(ok)):
            hosts = sorted({e[3] for e in bad})[:3]
            return ("problem", "Connection problems",
                    f"{len(bad)} connection{'s' if len(bad) != 1 else ''} failed in the last two minutes"
                    f" ({', '.join(hosts)}).")
        special = [m for m in ("alternative", "relay", "tor") if self.counts[m]]
        if special:
            via = " and ".join(METHOD_WORDS[m] for m in special)
            return ("alternative", "Using an alternative connection",
                    f"Blocked sites are reached through the {via}; everything else connects directly.")
        return "connected", "Connected", "Sites connect directly; nothing needed a workaround so far."


# ---------------------------------------------------------------------------- errors

_NOISE = ("starting ", "note:", "details in", "to share what happened", "waiting for tor",
          "restored the windows proxy", "stop requested", "--host-net:", "on. programs")


def last_message(output):
    """The last thing the bypass command said that is not routine, without the prefix."""
    msgs, cur = [], None
    for line in output.splitlines():
        if line.startswith("bypass: "):
            cur = [line[8:]]
            msgs.append(cur)
        elif cur is not None and line.startswith("        "):
            cur.append(line.strip())
        else:
            cur = None
    msgs = [" ".join(m) for m in msgs if not m[0].lower().startswith(_NOISE)]
    return msgs[-1] if msgs else ""


def explain(message, name):
    """A plain-words problem for a message from the bypass command: {text, action}."""
    low = message.lower()
    if "steam is already open outside bypass" in low:
        return {"text": "Steam is already open, so Bypass can't connect it. Bypass can close Steam "
                        "cleanly (as Steam > Exit does) and open it again through Bypass.",
                "action": "restart", "action_label": "Close Steam and start again"}
    if "already open through bypass" in low:
        return {"text": f"{name} is already running through Bypass (for example, started when you "
                        "signed in). Nothing else to do."}
    if "already open outside bypass" in low:
        return {"text": f"{name} is already open. Close it completely (check the system tray too), "
                        "then press Start again."}
    if "is not installed where bypass looks" in low:
        return {"text": f"{name} wasn't found on this PC. Choose its program file with Browse."}
    if "microsoft store" in low:
        return {"text": "Roblox from the Microsoft Store can't use Bypass, because Store apps may not "
                        "connect to programs on this PC. Install Roblox from roblox.com instead."}
    if "another bypass run is using the windows proxy setting" in low:
        return {"text": "Another session is already using the Windows proxy setting. Stop it first."}
    if "did not accept the proxy setting" in low:
        return {"text": "Windows didn't accept the proxy setting (an organisation policy or another "
                        "program controls it), so the app was not started."}
    if "needs tor.exe" in low:
        return {"text": "Tor fallback is on, but Tor isn't installed. Turn it off in Settings, or "
                        "install the Tor Expert Bundle."}
    if "tor did not finish connecting" in low:
        return {"text": "Tor couldn't connect, so the app was not started. Try again, or turn off "
                        "Tor fallback in Settings."}
    if low.startswith("could not start"):
        reason = message.split(":", 1)[1].strip() if ":" in message else ""
        if "%1" in reason or "win32 application" in reason.lower():
            reason = "it isn't a program this PC can run"   # Windows' own wording names "%1"
        return {"text": f"{name} couldn't be started" + (f" ({reason})." if reason else ".")
                        + " Check that the program file still exists and is a program."}
    if "did not exit within" in low:
        return {"text": "Steam didn't close within 90 seconds (a download or update may be "
                        "finishing). Try again when it's done."}
    if not message:
        return {"text": f"Bypass stopped unexpectedly before {name} could start."}
    # Unknown: show what bypass said, minus command-line advice that doesn't apply here.
    text = re.sub(r"\s*\(?(?:run|try|use)?:?\s*`?bypass [a-z-]+[^.;)]*`?\)?", "", message, flags=re.I)
    return {"text": text.strip() or message}


# ---------------------------------------------------------------------------- sessions

def _run_alive(status):
    """Is the run that wrote this status still going? (Not a later process with its number.)"""
    from ..winlaunch import same_process
    return same_process(status.get("pid"), status.get("created"))


def python_for_children():
    """python.exe, not pythonw.exe: the child's output must reach its output file."""
    exe = sys.executable
    if IS_WINDOWS and os.path.basename(exe).lower() == "pythonw.exe":
        alt = os.path.join(os.path.dirname(exe), "python.exe")
        if os.path.exists(alt):
            return alt
    return exe


class Session:
    def __init__(self, folder, spec):
        self.folder = folder
        self.id = os.path.basename(folder)
        self.spec = spec
        self.proc = None
        self.watch = LogWatch()
        self.stop_asked = False
        self.finished_at = None
        self.announced = False

    # paths
    def _p(self, name):
        return os.path.join(self.folder, name)

    @property
    def status(self):
        return read_status(self._p("status.json"))

    def command(self, python):
        flags = []
        if self.spec.get("tor"):
            flags.append("--tor")
        if self.spec.get("system") and not self.spec.get("hold"):
            flags.append("--system")
        if self.spec.get("restart"):
            flags.append("--restart")
        flags += self.spec.get("extra_flags", [])
        if self.spec.get("hold"):
            return [python, "-m", "bypassd", *flags, "on"]
        return [python, "-m", "bypassd", *flags, "--", *self.spec["cmd"]]

    def start(self, python=None, env=None):
        os.makedirs(self.folder, exist_ok=True)
        self.spec["started"] = time.time()
        with open(self._p("session.json"), "w", encoding="utf-8") as fh:
            json.dump(self.spec, fh)
        env = dict(env or os.environ)
        env["BYPASSD_SESSION_STATUS"] = self._p("status.json")
        env["BYPASSD_SESSION_STOP"] = self._p("stop")
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        out = open(self._p("output.txt"), "w", encoding="utf-8")
        try:
            kw = {"creationflags": NO_WINDOW | NEW_GROUP} if IS_WINDOWS else {"start_new_session": True}
            self.proc = subprocess.Popen(self.command(python or python_for_children()), env=env,
                                         stdin=subprocess.DEVNULL, stdout=out,
                                         stderr=subprocess.STDOUT, **kw)
        finally:
            out.close()
        return self

    @classmethod
    def reattach(cls, folder):
        try:
            with open(os.path.join(folder, "session.json"), encoding="utf-8") as fh:
                spec = json.load(fh)
        except (OSError, ValueError):
            return None
        s = cls(folder, spec)
        st = s.status
        if st.get("phase") == "done" or not _run_alive(st):
            return None
        return s

    def pid(self):
        return (self.proc.pid if self.proc else None) or self.status.get("pid")

    def alive(self):
        if self.proc is not None:
            return self.proc.poll() is None
        return _run_alive(self.status)

    def exit_code(self):
        st = self.status
        if st.get("phase") == "done" and st.get("rc") is not None:
            return st["rc"]
        if self.proc is not None:
            return self.proc.poll()
        return None

    def output(self):
        try:
            with open(self._p("output.txt"), encoding="utf-8", errors="replace") as fh:
                return fh.read()[-20000:]
        except OSError:
            return ""

    def stop(self):
        """Ask the run to stop: it closes its program and undoes its changes itself."""
        self.stop_asked = True
        try:
            open(self._p("stop"), "w").close()
        except OSError:
            pass
        if not IS_WINDOWS and self.alive():
            try:
                # SIGINT: the run cleans up as after Ctrl-C (SIGTERM would skip that).
                os.killpg(self.pid(), signal.SIGINT)
            except (OSError, TypeError):
                pass

    def force_stop(self):
        pid = self.pid()
        if not pid or not self.alive():
            return
        if IS_WINDOWS:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True,
                           creationflags=NO_WINDOW)
        else:
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                pass

    def to_dict(self, full=True):
        st = self.status
        if st.get("run_dir") and not self.watch.path:
            self.watch.path = os.path.join(st["run_dir"], "proxy.log")
        self.watch.poll()
        name = self.spec.get("name", "app")
        alive = self.alive()
        phase = st.get("phase") or "starting"
        if not alive:
            phase = "done"
            if self.finished_at is None:
                self.finished_at = time.time()
        d = {"id": self.id, "name": name, "app_id": self.spec.get("app_id"),
             "path": self.spec.get("path"), "args": self.spec.get("args", []),
             "scope": "system" if (self.spec.get("scope") == "system" or self.spec.get("hold")
                                   or st.get("mode") == "system") else "app",
             "hold": bool(self.spec.get("hold")), "tor": bool(self.spec.get("tor")),
             "started": self.spec.get("started"), "mode": st.get("mode"), "port": st.get("port"),
             "pid": self.pid(), "counts": dict(self.watch.counts), "failed": self.watch.failed,
             "log": list(self.watch.lines)[-400:] if full else [], "phase": phase, "ended": self.finished_at,
             "key": self.spec.get("key"), "failed_hosts": self.watch.failed_hosts(),
             "unverified_hosts": self.watch.unverified_hosts(), "folder": st.get("run_dir")}
        if d["scope"] == "system" and st.get("run_dir"):
            d["around"] = around_bypass(os.path.join(st["run_dir"], "connections.txt"))
        waited = time.time() - (self.spec.get("started") or time.time())
        if phase == "done":
            rc = self.exit_code()
            d["rc"] = rc
            if self.stop_asked or rc in (0, 130):
                closed = st.get("app_closed")
                d["state"] = {"level": "stopped", "label": "Stopped",
                              "detail": (f"{name} was still open and stays open without Bypass."
                                         if closed == "left" else
                                         f"{name} has closed and Bypass is off." if not self.spec.get("hold")
                                         else "The Windows proxy setting is back to what it was.")}
            else:
                msg = last_message(self.output())
                problem = explain(msg, name)
                if not msg and (st.get("app_pid") or self.spec.get("hold")):
                    problem = {"text": "Bypass stopped unexpectedly. If apps are offline now, use "
                                       "Restore Windows proxy settings."}
                d["state"] = {"level": "failed",
                              "label": "Couldn't start" if not st.get("app_pid") and not d["hold"]
                              else "Stopped with a problem",
                              "detail": problem["text"]}
                d["problem"] = problem
                d["technical"] = msg
        elif self.stop_asked or phase == "stopping":
            d["state"] = {"level": "busy", "label": "Stopping",
                          "detail": f"Asking {name} to close, then turning Bypass off."
                          if not self.spec.get("hold") else "Restoring the Windows proxy setting."}
        elif phase == "restarting":
            d["state"] = {"level": "busy", "label": "Restarting",
                          "detail": f"Closing the open {name} first"
                          + (" (as Steam > Exit does; a download may need a moment)." if (self.spec.get("key") == "steam.exe") else ".")}
        elif phase in ("starting", "tor"):
            d["state"] = {"level": "busy", "label": "Starting",
                          "detail": "Connecting to Tor (this can take a minute)." if phase == "tor"
                          else f"Preparing the connection for {name}."}
        else:
            app_only = not self.spec.get("hold") and self.spec.get("scope") != "system" and st.get("mode") != "system"
            level, label, detail = self.watch.state("your apps" if self.spec.get("hold") else name, waited,
                                                    app_only=app_only)
            d["state"] = {"level": level, "label": label, "detail": detail}
        return d


# Windows' own components that connect directly whatever the proxy setting says: not worth
# telling the user about.
_QUIET = {"svchost.exe", "system", "lsass.exe", "msmpeng.exe", "searchhost.exe", "searchapp.exe",
          "startmenuexperiencehost.exe", "lockapp.exe", "crossdeviceservice.exe", "smartscreen.exe",
          "microsoftstartfeedprovider.exe", "softlandingtask.exe", "widgets.exe", "widgetservice.exe",
          "phoneexperiencehost.exe", "onedrive.exe", "backgroundtaskhost.exe", "runtimebroker.exe",
          "taskhostw.exe", "explorer.exe", "msedgewebview2.exe", "textinputhost.exe", "shellexperiencehost.exe"}
_NICE = {"msedge.exe": "Edge", "chrome.exe": "Chrome", "firefox.exe": "Firefox", "brave.exe": "Brave",
         "steam.exe": "Steam", "steamwebhelper.exe": "Steam", "discord.exe": "Discord",
         "spotify.exe": "Spotify", "robloxplayerbeta.exe": "Roblox", "opera.exe": "Opera",
         "upc.exe": "Ubisoft Connect", "epicgameslauncher.exe": "Epic Games Launcher",
         "whatsapp.exe": "WhatsApp", "telegram.exe": "Telegram", "zoom.exe": "Zoom", "ms-teams.exe": "Teams"}


def around_bypass(path):
    """Programs that connected to the web around the proxy during a session, by name."""
    from ..wintcp import summarize
    out = {}
    for prog, n in summarize(path).items():
        low = prog.lower()
        if low in _QUIET or low.startswith("pid "):
            continue
        name = _NICE.get(low) or (prog[:-4] if low.endswith(".exe") else prog)
        out[name] = out.get(name, 0) + n
    return sorted(out, key=lambda k: -out[k])[:6]


class Manager:
    def __init__(self, sd, python=None, env=None, keep=20):
        self.root = os.path.join(sd, "sessions")
        os.makedirs(self.root, exist_ok=True)
        self.python, self.env, self.keep = python, env, keep
        self.sessions = {}
        self.lock = threading.Lock()
        self.activity = collections.deque(maxlen=200)
        self._prune()
        for name in sorted(os.listdir(self.root)):
            s = Session.reattach(os.path.join(self.root, name))
            if s:
                self.sessions[s.id] = s
                self.note("info", f"{s.spec.get('name')} is still running through Bypass.")

    def note(self, level, text):
        self.activity.append({"t": time.time(), "level": level, "text": text})

    def _prune(self):
        names = sorted(os.listdir(self.root))
        for name in names[:-self.keep] if len(names) > self.keep else []:
            folder = os.path.join(self.root, name)
            st = read_status(os.path.join(folder, "status.json"))
            if st.get("phase") == "done" or not _run_alive(st):
                shutil.rmtree(folder, ignore_errors=True)

    def running(self):
        return [s for s in self.sessions.values() if s.alive()]

    def conflict(self, spec):
        """Why this session can't start next to the running ones, or None."""
        for s in self.running():
            if spec.get("key") and s.spec.get("key") == spec.get("key"):
                return f"{s.spec.get('name')} is already running through Bypass."
            sys_new = spec.get("scope") == "system" or spec.get("hold")
            sys_old = s.spec.get("scope") == "system" or s.spec.get("hold")
            if sys_new and sys_old:
                if spec.get("hold"):
                    return (f"While {s.spec.get('name')} runs through Bypass, every app that follows "
                            "the Windows proxy setting already uses Bypass.")
                return (f"{s.spec.get('name')} is already using the Windows proxy setting. Only one "
                        "session at a time can use it: stop that one first.")
        return None

    def start(self, spec):
        with self.lock:
            why = self.conflict(spec)
            if why:
                raise ValueError(why)
            sid = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
            s = Session(os.path.join(self.root, sid), spec).start(self.python, self.env)
            self.sessions[sid] = s
        self.note("info", f"Started {spec.get('name')}" + (" with Tor fallback" if spec.get("tor") else "") + ".")
        return s

    def stop(self, sid):
        s = self.sessions.get(sid)
        if not s:
            raise KeyError(sid)
        s.stop()
        self.note("info", f"Stopping {s.spec.get('name')}.")
        threading.Thread(target=self._reap, args=(s,), daemon=True).start()
        return s

    def _reap(self, s, timeout=100):
        """A run that does not finish its own cleanup in time is ended; then its leftover
        proxy setting, if any, is restored by the app."""
        for _ in range(timeout):
            if not s.alive():
                return
            time.sleep(1)
        s.force_stop()
        self.note("warn", f"{s.spec.get('name')} didn't stop in time and was ended.")
        if self.after_force:
            self.after_force()

    after_force = None

    def stop_all(self, wait=100):
        for s in self.running():
            s.stop()
        end = time.time() + wait
        while time.time() < end and self.running():
            time.sleep(0.5)
        for s in self.running():
            s.force_stop()
        if self.after_force:
            self.after_force()

    def forget(self, sid):
        s = self.sessions.get(sid)
        if s and not s.alive():
            del self.sessions[sid]

    def list(self, full=True):
        out = []
        for s in list(self.sessions.values()):
            d = s.to_dict(full)
            if d["phase"] == "done" and not s.announced:
                s.announced = True          # once, in the activity log
                lvl = "error" if d["state"]["level"] == "failed" else "info"
                self.note(lvl, f"{d['name']}: {d['state']['label']}. {d['state']['detail']}")
            out.append(d)
        return out
