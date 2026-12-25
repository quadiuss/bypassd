"""Windows launcher: the same per-site chain as on Linux, reached through a local proxy.

Windows has no per-program network namespace, so traffic is brought to the proxy in one of
three ways, chosen per program:

  env      HTTP(S)_PROXY / ALL_PROXY for the program only (command-line tools, most runtimes)
  flag     --proxy-server for Chromium-family browsers (Chrome, Edge, Brave, Vivaldi, Opera)
  system   the Windows proxy setting (the one in Settings > Network > Proxy), set while the
           program runs and restored afterwards. Used for programs that follow it but ignore
           the others: Firefox, Steam, Roblox. Other programs that follow it get the same
           treatment meanwhile; sites that are not blocked still go direct, unchanged.

Behind the proxy everything is as on Linux: direct when a site works, a split ClientHello
when the network blocks it (sent straight from this machine, so the short fast split works),
Tor only with --tor. Game traffic (UDP) never touches the proxy.
"""
import copy
import ctypes
import glob
import json
import ntpath
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

from . import proxy as proxymod
from .exclusions import Exclusions
from .policy import DEFAULTS, load_config
from .wintcp import ConnSnapshot

IS_WINDOWS = sys.platform == "win32"

CHROMIUM = {"chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe", "chromium.exe",
            "helium.exe", "thorium.exe", "yandex.exe", "cromite.exe"}
SYSTEM_PROXY_APPS = {"firefox.exe", "zen.exe", "librewolf.exe", "floorp.exe", "waterfox.exe",
                     "steam.exe", "robloxplayerbeta.exe", "robloxplayerlauncher.exe",
                     "bloxstrap.exe", "fishstrap.exe", "roblox.exe",
                     "robloxplayerinstaller.exe"}
# A launcher that starts the real program and exits: keep the proxy up while these run.
# The Roblox player hands over to its installer to update, and the installer starts the new
# player; either may be the one bypass started.
_ROBLOX_CHAIN = ["RobloxPlayerInstaller.exe", "RobloxPlayerBeta.exe"]
WATCH = {"bloxstrap.exe": _ROBLOX_CHAIN, "fishstrap.exe": _ROBLOX_CHAIN,
         "robloxplayerlauncher.exe": _ROBLOX_CHAIN,
         "robloxplayerbeta.exe": _ROBLOX_CHAIN, "robloxplayerinstaller.exe": _ROBLOX_CHAIN,
         "steam.exe": ["steam.exe", "steamwebhelper.exe"]}
# Bloxstrap and Fishstrap open their settings window unless told to start the player.
PLAYER_FLAG = {"bloxstrap.exe": "-player", "fishstrap.exe": "-player"}
SINGLE_INSTANCE = {"steam.exe": "Steam", "firefox.exe": "Firefox", "zen.exe": "Zen",
                   "robloxplayerbeta.exe": "Roblox",
                   **{c: c[:-4].capitalize() for c in CHROMIUM},
                   "msedge.exe": "Edge", "chrome.exe": "Chrome"}


# ---------------------------------------------------------------------------- paths and apps

def state_dir():
    return os.environ.get("BYPASSD_STATE") or os.path.join(
        os.environ.get("LOCALAPPDATA") or os.path.expanduser("~\\AppData\\Local"), "bypassd")


def config_path():
    return os.environ.get("BYPASSD_CONFIG") or os.path.join(
        os.environ.get("APPDATA") or os.path.expanduser("~\\AppData\\Roaming"), "bypassd", "config.json")


def _first_existing(*patterns):
    for pat in patterns:
        hits = sorted(glob.glob(os.path.expandvars(pat)), key=os.path.getmtime, reverse=True)
        if hits:
            return hits[0]
    return None


def find_steam():
    path = _first_existing(r"%ProgramFiles(x86)%\Steam\steam.exe", r"%ProgramFiles%\Steam\steam.exe")
    if path:
        return path
    if IS_WINDOWS:
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam") as k:
                exe = winreg.QueryValueEx(k, "SteamExe")[0]
                if os.path.exists(exe):
                    return exe
        except OSError:
            pass
    return shutil.which("steam")


def find_roblox():
    """Bloxstrap/Fishstrap if installed (they keep Roblox updated), else the newest Roblox player."""
    return _first_existing(r"%LOCALAPPDATA%\Bloxstrap\Bloxstrap.exe",
                           r"%LOCALAPPDATA%\Fishstrap\Fishstrap.exe",
                           r"%LOCALAPPDATA%\Roblox\Versions\*\RobloxPlayerBeta.exe",
                           # installed with administrator rights:
                           r"%ProgramFiles%\Roblox\Versions\*\RobloxPlayerBeta.exe",
                           r"%ProgramFiles(x86)%\Roblox\Versions\*\RobloxPlayerBeta.exe")


def default_apps():
    return {
        "roblox": {"description": "Roblox (via Bloxstrap if installed)", "cmd": ["@roblox"],
                   "tor": False, "rules": []},
        "steam": {"description": "Steam client", "cmd": ["@steam"], "tor": False, "rules": []},
    }


KNOWN = {
    "chrome": [r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
               r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
               r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"],
    "msedge": [r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
               r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"],
    "brave": [r"%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe",
              r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe"],
    "vivaldi": [r"%LOCALAPPDATA%\Vivaldi\Application\vivaldi.exe"],
    "opera": [r"%LOCALAPPDATA%\Programs\Opera\opera.exe"],
    "firefox": [r"%ProgramFiles%\Mozilla Firefox\firefox.exe",
                r"%ProgramFiles(x86)%\Mozilla Firefox\firefox.exe"],
    "zen": [r"%ProgramFiles%\Zen Browser\zen.exe", r"%LOCALAPPDATA%\Zen Browser\zen.exe"],
    "librewolf": [r"%ProgramFiles%\LibreWolf\librewolf.exe"],
    # Helium (imput): per-user install next to its profile in %LOCALAPPDATA%\imput\Helium
    "helium": [r"%LOCALAPPDATA%\imput\Helium\Application\helium.exe",
               r"%LOCALAPPDATA%\imput\Helium\Application\chrome.exe",
               r"%ProgramFiles%\imput\Helium\Application\helium.exe",
               r"%ProgramFiles%\imput\Helium\Application\chrome.exe"],
    "ungoogled-chromium": [r"%LOCALAPPDATA%\Chromium\Application\chrome.exe"],
    "chromium": [r"%LOCALAPPDATA%\Chromium\Application\chrome.exe"],
    "thorium": [r"%LOCALAPPDATA%\Thorium\Application\thorium.exe"],
}
KNOWN["edge"] = KNOWN["msedge"]


def locate(name):
    """Path of a program by name: PATH first, then the usual install folders."""
    if os.path.isfile(name):
        return name
    found = shutil.which(name)
    if found:
        return found
    key = name.lower().removesuffix(".exe")
    if key == "steam":
        return find_steam()
    if key == "roblox":
        return find_roblox()
    return _first_existing(*KNOWN.get(key, [])) or _app_path(key)


def _app_path(key):
    """Windows' "App Paths" registry, where installers register programs by name."""
    if not IS_WINDOWS:
        return None
    import winreg
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(root, rf"Software\Microsoft\Windows\CurrentVersion\App Paths\{key}.exe") as k:
                exe = os.path.expandvars(winreg.QueryValueEx(k, "")[0].strip('"'))
                if os.path.isfile(exe):
                    return exe
        except OSError:
            continue
    return None


def resolve_cmd(cmd):
    """Expand @steam / @roblox to the installed program, and bare names via PATH."""
    cmd = list(cmd)
    if cmd and cmd[0] in ("@steam", "@roblox"):
        exe = find_steam() if cmd[0] == "@steam" else find_roblox()
        if not exe and cmd[0] == "@roblox" and store_roblox_family():
            sys.exit("bypass: " + store_roblox_note(store_roblox_family()))
        if not exe:
            what = "Steam" if cmd[0] == "@steam" else "Roblox (or Bloxstrap)"
            sys.exit(f"bypass: {what} is not installed where bypass looks for it.\n"
                     f"        Run it by path instead: bypass \"C:\\path\\to\\program.exe\"")
        cmd[0] = exe
        if len(cmd) == 1 and ntpath.basename(exe).lower() == "robloxplayerbeta.exe":
            cmd.append("-app")      # what Roblox's own launcher passes; without it the player exits
    elif cmd:
        found = locate(cmd[0])
        if found:
            cmd[0] = found
    flag = PLAYER_FLAG.get(ntpath.basename(cmd[0]).lower()) if cmd else None
    if flag and not any(a.lower() == flag for a in cmd[1:]):
        # A roblox-player: link stays an argument of -player, as Roblox's own handler passes it.
        cmd.insert(1, flag)
    return cmd


def app_key(exe_path):
    """Image name used for the tables above. Browsers save the Roblox installer under names
    such as RobloxPlayerInstaller-YDCWTRKHPV.exe or RobloxPlayerInstaller (1).exe."""
    exe = ntpath.basename(exe_path).lower()
    if not exe.endswith(".exe"):
        exe += ".exe"
    if exe.startswith("robloxplayerinstaller"):
        return "robloxplayerinstaller.exe"
    return exe


def pe_subsystem(path):
    """2 for a Windows GUI program, 3 for a console program (from the .exe header), or None.
    GUI programs mostly follow the Windows proxy setting (WinINet, WinHTTP with system
    settings, Chromium, Electron, .NET); console tools read the proxy variables."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return None
    if head[:2] != b"MZ" or len(head) < 64:
        return None
    pe = int.from_bytes(head[0x3C:0x40], "little")
    # PE signature, 20-byte file header, then the optional header; Subsystem is at +68 there
    if pe + 24 + 70 > len(head) or head[pe:pe + 4] != b"PE\0\0":
        return None
    return int.from_bytes(head[pe + 24 + 68:pe + 24 + 70], "little")


def capture_mode(exe_path, force_system=False):
    exe = app_key(exe_path)
    if force_system:
        return "system"
    if exe in CHROMIUM:
        return "flag"
    if exe in SYSTEM_PROXY_APPS:
        return "system"
    return "env"


# ---------------------------------------------------------------------------- processes

def running(image):
    """True if a process with this image name runs (tasklist; no extra modules needed)."""
    if not IS_WINDOWS:
        return False
    r = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {image}", "/NH", "/FO", "CSV"],
                       capture_output=True, text=True, creationflags=_NO_WINDOW)
    return f'"{image.lower()}"' in r.stdout.lower()


def pid_alive(pid):
    if not IS_WINDOWS:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    k32 = ctypes.windll.kernel32
    h = k32.OpenProcess(0x1000, False, pid)        # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return False
    code = ctypes.c_ulong()
    ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
    k32.CloseHandle(h)
    return bool(ok) and code.value == 259          # STILL_ACTIVE


_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0       # CREATE_NO_WINDOW

# The Bypass app's own window is a Microsoft Edge (or Chrome) process with its own profile
# folder, %LOCALAPPDATA%\bypassd\gui-window. It must never count as "the user's Edge is open",
# nor be closed when the user's browser is restarted.
GUI_WINDOW_MARK = "gui-window"


def processes():
    """[(pid, parent pid, image name)] of every process (Toolhelp snapshot), or None."""
    if not IS_WINDOWS:
        return None
    from ctypes import wintypes

    class ENTRY(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_wchar * 260)]

    k32 = ctypes.windll.kernel32
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)                 # TH32CS_SNAPPROCESS
    if not snap or snap == wintypes.HANDLE(-1).value:
        return None
    out = []
    try:
        e = ENTRY()
        e.dwSize = ctypes.sizeof(ENTRY)
        ok = k32.Process32FirstW(wintypes.HANDLE(snap), ctypes.byref(e))
        while ok:
            out.append((e.th32ProcessID, e.th32ParentProcessID, e.szExeFile))
            ok = k32.Process32NextW(wintypes.HANDLE(snap), ctypes.byref(e))
    finally:
        k32.CloseHandle(wintypes.HANDLE(snap))
    return out


def command_line(pid):
    """A process's command line (same user), or "" if it cannot be read."""
    if not IS_WINDOWS:
        return ""
    from ctypes import wintypes

    class USTR(ctypes.Structure):
        _fields_ = [("Length", ctypes.c_ushort), ("MaximumLength", ctypes.c_ushort),
                    ("Buffer", ctypes.c_void_p)]

    k32 = ctypes.windll.kernel32
    k32.OpenProcess.restype = wintypes.HANDLE
    h = k32.OpenProcess(0x1000, False, pid)                     # QUERY_LIMITED_INFORMATION
    if not h:
        return ""
    try:
        size = 32768
        buf = ctypes.create_string_buffer(size)
        ret = ctypes.c_ulong()
        # ProcessCommandLineInformation (60): a UNICODE_STRING followed by the text.
        status = ctypes.windll.ntdll.NtQueryInformationProcess(wintypes.HANDLE(h), 60, buf, size,
                                                               ctypes.byref(ret))
        if status != 0:
            return ""
        u = USTR.from_buffer(buf)
        return ctypes.wstring_at(u.Buffer, u.Length // 2) if u.Buffer else ""
    except (AttributeError, OSError, ValueError):
        return ""
    finally:
        k32.CloseHandle(wintypes.HANDLE(h))


def process_created(pid):
    """When a process was created (a number), or None. With the PID it identifies a process
    for sure: process ids are reused, never the pair."""
    if not IS_WINDOWS:
        try:
            with open(f"/proc/{pid}/stat") as fh:
                return int(fh.read().rsplit(")", 1)[1].split()[19])      # start time in ticks
        except (OSError, ValueError, IndexError):
            return None
    from ctypes import wintypes
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.restype = wintypes.HANDLE
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        return None
    try:
        c, e, k, u = (wintypes.FILETIME() for _ in range(4))
        if not k32.GetProcessTimes(wintypes.HANDLE(h), ctypes.byref(c), ctypes.byref(e),
                                   ctypes.byref(k), ctypes.byref(u)):
            return None
        return (c.dwHighDateTime << 32) | c.dwLowDateTime
    finally:
        k32.CloseHandle(wintypes.HANDLE(h))


# Programs that are never "part of" another app's session, even when it started them (a
# link opened in the browser, a folder in Explorer): never followed, never closed by Stop.
INDEPENDENT = CHROMIUM | {"firefox.exe", "zen.exe", "librewolf.exe", "floorp.exe", "waterfox.exe",
                          "explorer.exe", "steam.exe", "steamwebhelper.exe", "conhost.exe",
                          "werfault.exe", "openwith.exe"}


def other_instances(image, procs=None, cmdline=None):
    """PIDs of `image` that belong to the user, not to the Bypass app's own window (whose
    browser processes, and their children, are left out). Falls back to tasklist."""
    procs = processes() if procs is None else procs
    if procs is None:
        return [0] if running(image) else []
    cmdline = cmdline or command_line
    low = image.lower()
    ours = {pid for pid, _pp, name in procs
            if name.lower() == low and GUI_WINDOW_MARK in cmdline(pid).lower()}
    grew = bool(ours)
    while grew:                                  # renderers and helpers of the app's window
        grew = False
        for pid, ppid, _name in procs:
            if ppid in ours and pid not in ours:
                ours.add(pid)
                grew = True
    return [pid for pid, _pp, name in procs if name.lower() == low and pid not in ours]


def close_instances(image, find=None, kill=None, sleep=time.sleep, timeout=10):
    """Close the user's copies of a program (not the Bypass window): first as the window's
    close button would, then forced for what is left (Edge keeps background processes with
    no window). Returns the PIDs still running ([] when closed)."""
    find = find or (lambda: other_instances(image))
    kill = kill or _taskkill
    pids = find()
    for p in pids:
        kill(["/PID", str(p)])
    for _ in range(int(timeout)):
        pids = find()
        if not pids:
            return []
        sleep(1)
    for p in find():                    # a fresh list: never a PID that already exited
        kill(["/F", "/PID", str(p)])
    for _ in range(5):
        pids = find()
        if not pids:
            return []
        sleep(1)
    return pids


def wait_handoff(images, is_running=None, sleep=time.sleep, grace=3, stop=None):
    """Wait while any of `images` runs. A launcher may exit a moment before the program it
    hands over to appears, so "nothing runs" must hold for `grace` checks in a row.
    Returns False if `stop()` asked to end early."""
    is_running = is_running or running
    quiet = 0
    while quiet < grace:
        if stop and stop():
            return False
        if any(is_running(i) for i in images):
            quiet = 0
        else:
            quiet += 1
        sleep(2 if quiet == 0 else 1)
    return True


STEAM_IMAGES = ("steam.exe", "steamwebhelper.exe")


def shutdown_steam(exe, is_running=None, sleep=time.sleep, timeout=90, popen=subprocess.Popen,
                   resend=20):
    """Ask the running Steam to exit (as Steam menu > Exit does) and wait for it. Never kills
    Steam: a forced stop can corrupt a download in progress. A Steam that is still starting or
    updating may ignore the first request, so it is repeated every `resend` seconds.
    Returns the images still running ([] once Steam is gone)."""
    is_running = is_running or running
    left = list(STEAM_IMAGES)
    for i in range(int(timeout)):
        if i % resend == 0:
            popen([exe, "-shutdown"], creationflags=_NO_WINDOW)
        left = [img for img in STEAM_IMAGES if is_running(img)]
        if not left:
            sleep(2)                     # let Steam release its single-instance lock
            return []
        sleep(1)
    return left


def _taskkill(args, run=subprocess.run):
    try:
        run(["taskkill", *args], capture_output=True, creationflags=_NO_WINDOW, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass


class Descendants:
    """The processes a program starts, followed while it runs. Launchers (Discord's
    Update.exe, Epic, Riot, Battle.net and many installers) start the real program and exit:
    the session then stays on while any program they started still runs."""

    def __init__(self, root_pid, snapshot=None, created=None):
        self.root = root_pid
        self.snapshot = snapshot or processes
        self.created = created or process_created
        self.root_created = self.created(root_pid)       # taken while the root still runs
        self.pids = {}                                    # pid -> creation time

    def update(self):
        procs = self.snapshot()
        if not procs or self.root_created is None:
            return
        known = {self.root: self.root_created, **self.pids}
        grew = True
        while grew:
            grew = False
            for pid, ppid, name in procs:
                if ppid not in known or pid in known or name.lower() in INDEPENDENT:
                    continue
                ct = self.created(pid)
                # A child is created after its parent. An older process whose "parent" PID
                # matches only because Windows reused that number is not ours.
                if ct is None or ct < known[ppid]:
                    continue
                known[pid] = self.pids[pid] = ct
                grew = True

    def running(self):
        """The followed programs still running (the same processes: creation time checked)."""
        self.pids = {p: ct for p, ct in self.pids.items() if self.created(p) == ct}
        return sorted(self.pids)


def wait_descendants(desc, stop=None, sleep=time.sleep):
    """After the launcher exited: wait while a program it started runs (and keep following
    what those start). False if `stop()` asked to end early."""
    while True:
        if stop and stop():
            return False
        desc.update()
        if not desc.running():
            return True
        sleep(1)


def close_app(cmd0, child, is_running=None, sleep=time.sleep, timeout=15, kill=_taskkill,
              steam_shutdown=None, extra=()):
    """Stop button: ask the program this run started to close, as its own window's close
    button would (Steam: as Steam menu > Exit). Only the run's own process tree, and for a
    launcher the program it handed over to, is touched. Forced only after `timeout` seconds.
    Returns "closed", "forced" or "left" (Steam that did not exit; never forced)."""
    is_running = is_running or running
    exe = app_key(cmd0)
    if exe == "steam.exe":
        left = (steam_shutdown or shutdown_steam)(cmd0, is_running=is_running, sleep=sleep, timeout=60)
        return "left" if left else "closed"
    images = [i for i in WATCH.get(exe, []) if i.lower() != exe]
    # The program, and what it started (followed by creation time, independent programs such
    # as a browser it opened left out). No /T: taskkill would include those too.
    extra = extra if callable(extra) else (lambda pids=list(extra): [p for p in pids if pid_alive(p)])
    alive = lambda: ((child is not None and child.poll() is None) or any(is_running(i) for i in images)  # noqa: E731
                     or bool(extra()))
    if child is not None and child.poll() is None:
        kill(["/PID", str(child.pid)])
    for img in images:
        kill(["/IM", img])
    for p in extra():
        kill(["/PID", str(p)])
    for _ in range(int(timeout)):
        if not alive():
            return "closed"
        sleep(1)
    if child is not None and child.poll() is None:
        kill(["/F", "/PID", str(child.pid)])
    for img in images:
        kill(["/F", "/IM", img])
    for p in extra():
        kill(["/F", "/PID", str(p)])
    return "forced"


# ---------------------------------------------------------------------------- system proxy

INET_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
INET_VALUES = ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL", "AutoDetect")


class WinReg:
    """The few registry calls needed, behind an interface tests can replace."""

    def __init__(self):
        import winreg
        self.w = winreg

    def read(self):
        out = {}
        with self.w.OpenKey(self.w.HKEY_CURRENT_USER, INET_KEY) as k:
            for name in INET_VALUES:
                try:
                    val, typ = self.w.QueryValueEx(k, name)
                    out[name] = [val, typ]
                except OSError:
                    out[name] = None
        return out

    def write(self, values):
        with self.w.OpenKey(self.w.HKEY_CURRENT_USER, INET_KEY, 0, self.w.KEY_SET_VALUE) as k:
            for name, v in values.items():
                if v is None:
                    try:
                        self.w.DeleteValue(k, name)
                    except OSError:
                        pass
                else:
                    self.w.SetValueEx(k, name, 0, v[1], v[0])
        self.refresh()

    RUNONCE_KEY = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"

    def set_runonce(self, name, command):
        with self.w.CreateKeyEx(self.w.HKEY_CURRENT_USER, self.RUNONCE_KEY, 0, self.w.KEY_SET_VALUE) as k:
            self.w.SetValueEx(k, name, 0, self.w.REG_SZ, command)

    def clear_runonce(self, name):
        try:
            with self.w.OpenKey(self.w.HKEY_CURRENT_USER, self.RUNONCE_KEY, 0, self.w.KEY_SET_VALUE) as k:
                self.w.DeleteValue(k, name)
        except OSError:
            pass

    RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"

    def get_run(self, name):
        try:
            with self.w.OpenKey(self.w.HKEY_CURRENT_USER, self.RUN_KEY) as k:
                return self.w.QueryValueEx(k, name)[0]
        except OSError:
            return None

    def set_run(self, name, command):
        with self.w.CreateKeyEx(self.w.HKEY_CURRENT_USER, self.RUN_KEY, 0, self.w.KEY_SET_VALUE) as k:
            if command is None:
                try:
                    self.w.DeleteValue(k, name)
                except OSError:
                    pass
            else:
                self.w.SetValueEx(k, name, 0, self.w.REG_SZ, command)

    def per_machine_policy(self):
        """True if group policy makes proxy settings per-machine (HKCU changes are then ignored)."""
        for path in (r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings",):
            try:
                with self.w.OpenKey(self.w.HKEY_LOCAL_MACHINE, path) as k:
                    return self.w.QueryValueEx(k, "ProxySettingsPerUser")[0] == 0
            except OSError:
                continue
        return False

    @staticmethod
    def refresh():
        try:
            wininet = ctypes.windll.wininet
            wininet.InternetSetOptionW(0, 39, 0, 0)   # INTERNET_OPTION_SETTINGS_CHANGED
            wininet.InternetSetOptionW(0, 37, 0, 0)   # INTERNET_OPTION_REFRESH
        except (AttributeError, OSError):
            pass


REG_DWORD, REG_SZ = 4, 1
# Addresses that never go through bypass: this PC, private networks, link-local and Windows' "is
# there internet?" check (through a proxy it would report "No internet" while everything works).
# The user's excluded sites, and the exceptions the user already had, are added to these.
PROXY_OVERRIDE = ";".join(["<local>", "localhost", "127.*", "10.*", "192.168.*", "169.254.*",
                           *(f"172.{n}.*" for n in range(16, 32)), "[::1]",
                           "www.msftconnecttest.com",
                           "ipv6.msftconnecttest.com", "www.msftncsi.com"])


def same_process(pid, created):
    """Is this the process that was meant, not a later one that got its number? (`created`
    None: written by an older version, only the number is known.)"""
    if not pid or not pid_alive(pid):
        return False
    return created is None or process_created(pid) in (None, created)


class SystemProxy:
    """Points the Windows proxy setting at us, and puts back exactly what was there.

    The previous values are saved to a file first, so a run that was killed (closed console,
    power loss) is undone by the next `bypass` command, or by `bypass off`."""

    def __init__(self, sd, reg=None):
        self.backup = os.path.join(sd, "system-proxy-backup.json")
        self.reg = reg or WinReg()

    def holder(self):
        """PID of a live bypass run that holds the setting, or None."""
        try:
            with open(self.backup) as fh:
                data = json.load(fh)
                pid = data.get("pid")
        except (OSError, ValueError, AttributeError):
            return None
        return pid if pid != os.getpid() and same_process(pid, data.get("created")) else None

    RUNONCE_NAME = "bypassd-restore-proxy"

    def _load(self):
        try:
            with open(self.backup) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    def _still_ours(self, data):
        """Is the current setting still the one this run set? (Another tool, such as a VPN
        client, may have changed it meanwhile; then its setting must not be overwritten.)"""
        port = data.get("port")
        if port is None:
            return True
        now = self.reg.read()
        server = (now.get("ProxyServer") or [None])[0]
        return server == f"127.0.0.1:{port}"

    def _restore(self, data):
        if self._still_ours(data):
            self.reg.write(data["values"])
            restored = True
        else:
            restored = False
        try:
            os.unlink(self.backup)
        except OSError:
            pass
        if hasattr(self.reg, "clear_runonce"):
            self.reg.clear_runonce(self.RUNONCE_NAME)
        return restored

    def recover(self):
        """Undo a setting left behind by a run that no longer exists. True if something was undone."""
        if not os.path.exists(self.backup) or self.holder():
            return False
        data = self._load()
        if not data or "values" not in data:
            try:
                os.unlink(self.backup)
            except OSError:
                pass
            return False
        return self._restore(data)

    def notes(self):
        """Things the user should know before the setting is changed."""
        out = []
        if hasattr(self.reg, "per_machine_policy") and self.reg.per_machine_policy():
            out.append("a group policy makes proxy settings apply per machine, so this change may be "
                       "ignored; programs that follow it will then not use bypass")
        cur = self.reg.read()
        if (cur.get("ProxyEnable") or [0])[0] == 1 and (cur.get("ProxyServer") or [""])[0]:
            out.append(f"your proxy setting ({cur['ProxyServer'][0]}) is replaced while bypass runs "
                       "and put back afterwards")
        elif (cur.get("AutoConfigURL") or [""])[0]:
            out.append("your automatic proxy script (PAC) is switched off while bypass runs "
                       "and put back afterwards")
        return out

    @staticmethod
    def override(saved, extra=()):
        """The exception list while bypass is on: ours, the user's excluded sites, and what
        the user already had (an intranet they had exempted must keep working)."""
        mine = PROXY_OVERRIDE.split(";")
        theirs = [x.strip() for x in ((saved.get("ProxyOverride") or [""])[0] or "").split(";")]
        return ";".join(dict.fromkeys([*mine, *extra, *(x for x in theirs if x)]))

    def update_override(self, extra):
        """The excluded sites changed while bypass is on."""
        data = self._load()
        if data and data.get("pid") == os.getpid() and self._still_ours(data):
            self.reg.write({"ProxyOverride": [self.override(data["values"], extra), REG_SZ]})
            return True
        return False

    def enable(self, port, restore_command=None, extra=()):
        self.recover()
        if self.holder():
            raise RuntimeError("another bypass run is using the Windows proxy setting; close it first")
        saved = self.reg.read()
        tmp = self.backup + ".tmp"
        with open(tmp, "w") as fh:
            json.dump({"pid": os.getpid(), "created": process_created(os.getpid()), "port": port,
                       "values": saved}, fh)
        os.replace(tmp, self.backup)
        if restore_command and hasattr(self.reg, "set_runonce"):
            # Reboot, sign-out or power loss while on: Windows runs this once at the next sign-in.
            self.reg.set_runonce(self.RUNONCE_NAME, restore_command)
        self.reg.write({
            "ProxyEnable": [1, REG_DWORD],
            "ProxyServer": [f"127.0.0.1:{port}", REG_SZ],
            "ProxyOverride": [self.override(saved, extra), REG_SZ],
            "AutoConfigURL": None,      # a PAC script would override the manual setting
            "AutoDetect": [0, REG_DWORD],
        })
        now = self.reg.read()
        if (now.get("ProxyServer") or [None])[0] != f"127.0.0.1:{port}" or \
                (now.get("ProxyEnable") or [0])[0] != 1:
            # Never start the program on a setting that did not take: it would bypass nothing.
            self._restore(self._load() or {"values": saved})
            raise RuntimeError("Windows did not accept the proxy setting (a policy or another "
                               "program may control it)")

    def disable(self):
        data = self._load()
        if not data or data.get("pid") not in (None, os.getpid()):
            return
        if not self._restore(data):
            print("bypass: another program changed the Windows proxy setting while bypass ran; "
                  "left it as that program set it.", file=sys.stderr)


def restore_command():
    """Command line that undoes the proxy setting, for RunOnce (no console window if possible)."""
    exe = sys.executable
    w = os.path.join(os.path.dirname(exe), "pythonw.exe")
    if os.path.exists(w):
        exe = w
    return f'"{exe}" -m bypassd.cli off'


def on_console_close(callback):
    """Run callback when the console window is closed, or the user signs out or shuts down.
    (Ctrl-C is handled by KeyboardInterrupt.) Returns a handle that must be kept alive."""
    if not IS_WINDOWS:
        return None
    HANDLER = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_ulong)

    def handler(event):
        if event in (2, 5, 6):          # CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT
            try:
                callback()
            except Exception:           # noqa: BLE001 - never raise into Windows
                pass
        return 0                        # let Windows continue (close the process)

    h = HANDLER(handler)
    ctypes.windll.kernel32.SetConsoleCtrlHandler(h, True)
    return h


# ---- Microsoft Store Roblox: Store apps cannot connect to 127.0.0.1 unless exempted.

STORE_PKG_KEY = (r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion"
                 r"\AppModel\Repository\Packages")


def store_roblox_family():
    """Package family name of Roblox from the Microsoft Store, if installed for this user."""
    if not IS_WINDOWS:
        return None
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, STORE_PKG_KEY) as k:
            i = 0
            while True:
                name = winreg.EnumKey(k, i)
                i += 1
                if name.upper().startswith("ROBLOXCORPORATION.ROBLOX_"):
                    pkg, _, publisher = name.partition("__")
                    return f"{pkg.split('_')[0]}_{publisher}"
    except OSError:
        return None


def store_roblox_note(family):
    return ("Roblox from the Microsoft Store cannot use bypass: Store apps are not allowed to\n"
            "        connect to this PC's own proxy (127.0.0.1). Either install Roblox from roblox.com\n"
            "        (recommended), or allow it once in an ADMINISTRATOR terminal:\n"
            f"          CheckNetIsolation LoopbackExempt -a -n={family}")


# ---------------------------------------------------------------------------- Tor

def start_tor(run_dir):
    """Start tor.exe (Tor Expert Bundle) with a private SOCKS port; returns (process, "127.0.0.1:port")."""
    tor = shutil.which("tor") or _first_existing(r"%ProgramFiles%\Tor\tor.exe",
                                                  r"%LOCALAPPDATA%\Tor\tor.exe",
                                                  r"%USERPROFILE%\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe")
    if not tor:
        sys.exit("bypass: --tor needs tor.exe. Install the Tor Expert Bundle from torproject.org\n"
                 "        and put tor.exe on your PATH (or keep Tor Browser on your Desktop).")
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    data = os.path.join(run_dir, "tor-data")
    os.makedirs(data, exist_ok=True)
    logf = os.path.join(run_dir, "tor.log")
    proc = subprocess.Popen([tor, "--SocksPort", f"127.0.0.1:{port}", "--DataDirectory", data,
                             "--Log", f"notice file {logf}", "--ClientOnly", "1"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=_NO_WINDOW)
    print("bypass: waiting for Tor to connect...", file=sys.stderr)
    for _ in range(180):
        try:
            with open(logf, errors="replace") as fh:
                if "Bootstrapped 100%" in fh.read():
                    return proc, f"127.0.0.1:{port}"
        except OSError:
            pass
        if proc.poll() is not None:
            break
        time.sleep(1)
    proc.kill()
    sys.exit(f"bypass: Tor did not finish connecting (log: {logf})")


# ---------------------------------------------------------------------------- run

class _Tee:
    """-v shows the log live and still keeps it in the run folder (for `bypass report`)."""

    def __init__(self, *streams):
        self.streams = streams

    def write(self, text):
        for s in self.streams:
            try:
                s.write(text)
            except (OSError, ValueError, AttributeError):
                pass

    def flush(self):
        for s in self.streams:
            try:
                s.flush()
            except (OSError, ValueError, AttributeError):
                pass


def _log_to(path, verbose):
    fh = open(path, "a", buffering=1, encoding="utf-8")
    proxymod.set_log_stream(_Tee(fh, sys.stderr) if verbose and sys.stderr else fh)
    return fh


def _follow_exclusions(exclusions, sysproxy, over):
    """Keep the Windows exception list in step with the excluded sites while bypass is on."""
    sites = exclusions.sites
    while not over.wait(1):
        exclusions.refresh()
        if exclusions.sites != sites and not over.is_set():
            sites = exclusions.sites
            try:
                sysproxy.update_override(exclusions.override_entries())
            except OSError:
                pass


def run(cmd, cfg, *, tor=False, verbose=False, label=None, force_system=False, hold=False,
        reg=None, sd=None, host_net=False, info=None, restart=False, cfg_path=None):
    """Run cmd with its traffic going through the bypass. `hold` (bypass on): no program,
    keep the Windows proxy setting on until Ctrl-C. Returns the exit code."""
    from .frontproxy import FrontProxy
    from .sessionlink import Link
    link = Link.from_env()
    sd = sd or state_dir()
    os.makedirs(sd, exist_ok=True)
    run_dir = tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S-"), dir=_runs(sd))
    open(os.path.join(run_dir, ".active"), "w").close()
    if info is not None:
        info["run_dir"] = run_dir
    link.update(pid=os.getpid(), created=process_created(os.getpid()), run_dir=run_dir, phase="starting")
    log_path = os.path.join(run_dir, "proxy.log")
    logfh = _log_to(log_path, verbose)
    _write_last(sd, log_path)

    # The Windows proxy setting exists only on Windows (tests pass a fake registry).
    sysproxy = SystemProxy(sd, reg) if (IS_WINDOWS or reg is not None) else None
    if sysproxy and sysproxy.recover():
        print("bypass: restored the Windows proxy setting left by an earlier run.", file=sys.stderr)

    eff = {**copy.deepcopy(DEFAULTS), **copy.deepcopy(cfg)}
    crl_server = None
    eff["decoy_names"] = []          # the automatic relay fallback is not used on Windows:
    eff["relay"] = False             # only sites added with `bypass block <site> --relay`,
    if IS_WINDOWS and cfg.get("rules") and any(r.get("mode") == "decoy" for r in cfg["rules"]):
        from . import winrelay       # and only once Windows trusts the relay certificate
        st = winrelay.status(sd, domains=winrelay.relay_domains(cfg))
        if st == "ok":
            eff["relay"] = "rules"
            try:
                winrelay.refresh_crl(sd)
                crl_server = winrelay.CrlServer(sd).start()
            except OSError as e:
                print(f"bypass: note: could not renew the relay's revocation list: {e}", file=sys.stderr)
        else:
            print("bypass: note: relay sites are set but Windows does not trust the relay "
                  "certificate;\n        run: bypass relay --repair", file=sys.stderr)
    tor_proc = None
    if tor:
        link.update(phase="tor")
        try:
            tor_proc, eff["tunnel_socks5"] = start_tor(run_dir)
        except SystemExit:
            link.update(phase="done", rc=1)
            raise

    try:
        if not hold:
            cmd = resolve_cmd(cmd)
            exe = ntpath.basename(cmd[0]).lower()
            if exe in SINGLE_INSTANCE and other_instances(ntpath.basename(cmd[0])):
                held = sysproxy.holder() if sysproxy else None
                if held and not restart:
                    sys.exit(f"bypass: {SINGLE_INSTANCE[exe]} is already open through bypass (run {held},"
                             " for example the one started at sign-in).\n        Nothing to do; it is"
                             " already bypassed.")
                if restart:
                    link.update(phase="restarting")
                if exe == "steam.exe" and restart:
                    print("bypass: asking the open Steam to exit (as Steam menu > Exit does)...",
                          file=sys.stderr)
                    left = shutdown_steam(cmd[0])
                    if left:
                        sys.exit(f"bypass: Steam did not exit within 90 s (still running: {', '.join(left)};"
                                 " a download or update\n        may be finishing). Try again when it is"
                                 " done, or use Steam menu > Exit.")
                    for _ in range(30):         # the bypass run that held Steam ends a moment later
                        if not (sysproxy and sysproxy.holder()):
                            break
                        time.sleep(1)
                elif exe == "steam.exe":
                    sys.exit("bypass: Steam is already open outside bypass (it starts with Windows by default),"
                             "\n        so a new window would only reconnect to it. Either:\n"
                             "          bypass --restart steam      close it cleanly and reopen it through bypass\n"
                             "          bypass autostart steam      make Steam start through bypass at sign-in")
                elif restart:
                    print(f"bypass: closing the open {SINGLE_INSTANCE[exe]} to reopen it through bypass...",
                          file=sys.stderr)
                    left = close_instances(ntpath.basename(cmd[0]))
                    if left:
                        sys.exit(f"bypass: {SINGLE_INSTANCE[exe]} could not be closed (still running: "
                                 f"{len(left)} process(es)). Close it yourself, then try again.")
                    if exe in CHROMIUM:
                        cmd = cmd + ["--restore-last-session"]      # bring its tabs back
                else:
                    sys.exit(f"bypass: {SINGLE_INSTANCE[exe]} is already open outside bypass (browsers may"
                             " also run in the\n        background). Close it completely, or let bypass do it:"
                             f" bypass --restart {exe[:-4]}")
            mode = capture_mode(cmd[0], force_system)
            if host_net and mode == "system":
                mode = "env"           # Linux --host-net: there is no Windows proxy setting
    except SystemExit:
        # Refused before anything ran: leave no empty run behind (`bypass report` shows the last 3).
        link.update(phase="done", rc=1, run_dir=None)
        proxymod.set_log_stream(None)
        logfh.close()
        shutil.rmtree(run_dir, ignore_errors=True)
        raise
    if hold:
        mode = "system"

    px = FrontProxy(eff, sd)
    px.exclusions = Exclusions(eff.get("exclude"), cfg_path)
    try:
        port = px.start()
    except OSError as e:
        link.update(phase="done", rc=1)
        if tor_proc is not None:
            tor_proc.kill()
        sys.exit(f"bypass: the local connection service could not start: {e.strerror or e}")
    link.update(port=port, mode=mode)
    env = dict(os.environ)
    url = f"http://127.0.0.1:{port}"
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env[k] = url
    env["ALL_PROXY"] = env["all_proxy"] = f"socks5h://127.0.0.1:{port}"
    env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1,::1"
    if host_net and len(cmd) > 2 and ntpath.basename(cmd[0]) == "flatpak" and "run" in cmd:
        # Flatpak sandboxes get only the variables passed explicitly.
        i = cmd.index("run") + 1
        cmd = cmd[:i] + [f"--env={k}={env[k]}" for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy",
                         "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy")] + cmd[i:]
    if mode == "flag":
        # Last on the command line, so it wins over a --proxy-server the user passed or set up.
        cmd = cmd + [f"--proxy-server=socks5://127.0.0.1:{port}", "--proxy-bypass-list=<-loopback>"]
    name = label or ("the Windows proxy setting" if hold else ntpath.basename(cmd[0]))
    rc = 0
    close_handle = snap = child = desc = None
    over = threading.Event()
    try:
        if mode == "system":
            for note in sysproxy.notes():
                print(f"bypass: note: {note}.", file=sys.stderr)
            fam = store_roblox_family()
            if fam and (hold or "roblox" in name.lower()):
                print("bypass: note: " + store_roblox_note(fam), file=sys.stderr)
            sysproxy.enable(port, restore_command() if IS_WINDOWS else None,
                            extra=px.exclusions.override_entries())
            threading.Thread(target=_follow_exclusions, args=(px.exclusions, sysproxy, over),
                             daemon=True).start()
            close_handle = on_console_close(sysproxy.disable)
        if IS_WINDOWS:
            # Which programs connect around the proxy (for `bypass report`).
            snap = ConnSnapshot(os.path.join(run_dir, "connections.txt"),
                                also=[tor_proc.pid] if tor_proc else ()).start()
        if hold:
            print(f"bypass: on. Programs that follow the Windows proxy setting now use the bypass.\n"
                  f"        Start Roblox, Steam or a browser normally. Press Ctrl-C to turn it off.",
                  file=sys.stderr)
            link.update(phase="running")
            while not link.stop_requested():
                time.sleep(1)
            raise KeyboardInterrupt
        print(f"bypass: starting {name}" + (" (with Tor)" if tor else "")
              + (" - the Windows proxy setting is on until it closes" if mode == "system" else ""),
              file=sys.stderr)
        # Started from the desktop app: the program gets no console streams of ours.
        quiet = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
                 "stderr": subprocess.DEVNULL} if link.active else {}
        child = subprocess.Popen(cmd, env=env, **quiet)
        link.update(phase="running", app_pid=child.pid)
        desc = Descendants(child.pid) if IS_WINDOWS else None
        ticks = 0
        while child.poll() is None and not link.stop_requested():
            time.sleep(0.5)
            ticks += 1
            if desc is not None and ticks % 2 == 0:
                desc.update()           # what it starts, for a launcher that exits early
        if link.stop_requested():
            raise KeyboardInterrupt
        rc = child.returncode
        images = WATCH.get(app_key(cmd[0]))
        if images:
            # The launcher handed over to the real program: stay up while it runs.
            if not wait_handoff(images, stop=link.stop_requested):
                raise KeyboardInterrupt
        elif desc is not None:
            desc.update()
            if desc.running():
                print(f"bypass: {name} handed over to the program it started; staying on while it runs.",
                      file=sys.stderr)
                if not wait_descendants(desc, stop=link.stop_requested):
                    raise KeyboardInterrupt
    except KeyboardInterrupt:
        if link.stop_requested() and not hold:
            link.update(phase="stopping")
            print(f"bypass: stop requested: asking {name} to close...", file=sys.stderr)
            if desc is not None:
                desc.update()
            how = close_app(cmd[0], child, extra=desc.running if desc is not None else ())
            link.update(app_closed=how)
            if how == "left":
                print(f"bypass: {name} did not exit; it stays open without bypass.", file=sys.stderr)
        rc = 130
    except RuntimeError as e:
        print(f"bypass: {e}", file=sys.stderr)
        rc = 1
    except OSError as e:
        # The program could not be started (missing, not a program, blocked), or a setting
        # could not be changed. Everything changed so far is undone below.
        what = f"could not start {name}" if child is None else "stopped"
        print(f"bypass: {what}: {e.strerror or e}", file=sys.stderr)
        rc = 1
    finally:
        over.set()
        if snap is not None:
            snap.stop()
        if IS_WINDOWS and not hold and ntpath.basename(cmd[0]).lower() == "steam.exe":
            try:
                autostart_reassert(sd)
            except OSError:
                pass
        if mode == "system":
            sysproxy.disable()
        del close_handle
        px.stop()
        if tor_proc is not None:
            tor_proc.kill()
        proxymod.set_log_stream(None)
        logfh.close()
        if crl_server is not None:
            crl_server.stop()
        try:
            os.unlink(os.path.join(run_dir, ".active"))
        except OSError:
            pass
        link.update(phase="done", rc=rc)
    if rc not in (0, 130):
        print(f"bypass: details in {log_path}", file=sys.stderr)
    return rc


# ---------------------------------------------------------------------------- autostart

AUTOSTART_NAME = "bypass-steam"    # bypass's own sign-in entry
STEAM_RUN_NAME = "Steam"           # Steam's sign-in entry, set aside while autostart is on


def bypass_command(args):
    """Command line that runs bypass without a console window (for sign-in entries)."""
    exe = sys.executable
    w = os.path.join(os.path.dirname(exe), "pythonw.exe")
    if os.path.exists(w):
        exe = w
    return f'"{exe}" -m bypassd {args}'


def _autostart_file(sd):
    return os.path.join(sd, "autostart-backup.json")


def _autostart_data(sd):
    try:
        with open(_autostart_file(sd)) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def autostart_on(app, sd=None, reg=None, command=None):
    """Make Steam start through bypass at sign-in. bypass adds its own HKCU Run entry and
    sets Steam's own entry aside (saved, put back by autostart_off), so Steam does not also
    start outside bypass. A separate name also means a "disabled" mark Task Manager keeps for
    Steam's entry does not apply to bypass's."""
    if app != "steam":
        sys.exit("bypass: autostart supports: steam")
    sd = sd or state_dir()
    reg = reg or WinReg()
    data = _autostart_data(sd) or {"steam_entry": None}
    steam_entry = reg.get_run(STEAM_RUN_NAME)
    if steam_entry:
        data["steam_entry"] = steam_entry
        reg.set_run(STEAM_RUN_NAME, None)
    os.makedirs(sd, exist_ok=True)
    with open(_autostart_file(sd), "w") as fh:
        json.dump(data, fh)
    reg.set_run(AUTOSTART_NAME, command or bypass_command("steam -silent"))
    print("bypass: Steam now starts through bypass when you sign in to Windows.\n"
          "        Undo: bypass autostart --off")
    return 0


def autostart_reassert(sd=None, reg=None):
    """Steam may write its own sign-in entry back (its "Run Steam when my computer starts"
    setting). While autostart is on, set it aside again so Steam does not start twice."""
    sd = sd or state_dir()
    data = _autostart_data(sd)
    if data is None:
        return False
    reg = reg or WinReg()
    steam_entry = reg.get_run(STEAM_RUN_NAME)
    if not steam_entry:
        return False
    data["steam_entry"] = steam_entry
    with open(_autostart_file(sd), "w") as fh:
        json.dump(data, fh)
    reg.set_run(STEAM_RUN_NAME, None)
    return True


def autostart_off(sd=None, reg=None, quiet=False):
    sd = sd or state_dir()
    reg = reg or WinReg()
    data = _autostart_data(sd)
    reg.set_run(AUTOSTART_NAME, None)
    if data is None:
        if not quiet:
            print("bypass: autostart is not on.")
        return 0
    # Put Steam's entry back only if Steam has not written a new one meanwhile.
    if data.get("steam_entry") and not reg.get_run(STEAM_RUN_NAME):
        reg.set_run(STEAM_RUN_NAME, data["steam_entry"])
    os.unlink(_autostart_file(sd))
    if not quiet:
        print("bypass: Steam's own sign-in setting is back." if data.get("steam_entry")
              else "bypass: removed the sign-in entry (Steam did not start at sign-in before).")
    return 0


def autostart_status(sd=None, reg=None):
    """'off', 'on', or 'twice' (Steam put its own entry back: it also starts outside bypass)."""
    sd = sd or state_dir()
    reg = reg or WinReg()
    if not reg.get_run(AUTOSTART_NAME):
        return "off"
    return "twice" if reg.get_run(STEAM_RUN_NAME) else "on"


def turn_off(sd=None, reg=None):
    sp = SystemProxy(sd or state_dir(), reg)
    holder = sp.holder()
    if holder:
        print(f"bypass: a bypass run (process {holder}) is holding the proxy setting; "
              "close that window or press Ctrl-C in it.", file=sys.stderr)
        return 1
    if sp.recover():
        print("bypass: the Windows proxy setting is back to what it was.")
    else:
        print("bypass: nothing to undo; the Windows proxy setting is not changed by bypass.")
    return 0


def doctor(cfg_path):
    ok = sys.version_info >= (3, 10)
    print(f"  {'ok ' if ok else 'OLD'}  Python {sys.version.split()[0]}" + ("" if ok else "  -> install 3.10+"))
    tor = shutil.which("tor")
    print(f"  {'ok ' if tor else '-- '}  tor.exe   " + ("--tor available" if tor else
          "optional, for --tor (Tor Expert Bundle from torproject.org)"))
    steam, roblox = find_steam(), find_roblox()
    fam = store_roblox_family()
    if fam:
        print("  !!   Roblox (Microsoft Store) " + store_roblox_note(fam))
    try:
        if IS_WINDOWS and WinReg().per_machine_policy():
            print("  !!   A group policy applies proxy settings per machine: `bypass on` and Steam/"
                  "Roblox/Firefox may not use bypass. Browsers via `bypass chrome` still work.")
    except OSError:
        pass
    print(f"  {'ok ' if steam else '-- '}  Steam     {steam or 'not found (bypass steam needs it)'}")
    print(f"  {'ok ' if roblox else '-- '}  Roblox    {roblox or 'not found (bypass roblox needs it)'}")
    if IS_WINDOWS:
        from . import winrelay
        sites = winrelay.relay_domains(load_config(cfg_path))
        if sites:
            rst = winrelay.status(state_dir(), domains=sites)
            print(f"  {'ok ' if rst == 'ok' else '!! '}  Relay     {', '.join(sites)}: certificate "
                  + ("trusted" if rst == "ok" else "NOT trusted -> bypass relay --repair"))
        st = autostart_status()
        if st == "twice":
            print("  !!   Autostart: Steam added its own sign-in entry back, so it also starts outside "
                  "bypass. Run: bypass autostart steam")
        elif st == "on":
            print("  ok   Autostart: Steam starts through bypass at sign-in")
    cfg = load_config(cfg_path)
    print(f"Config:  {cfg_path}  ({len(cfg.get('rules', []))} blocked sites, {len(cfg.get('apps') or {})} apps)")
    print(f"State:   {state_dir()}")
    print(f"Command: {shutil.which('bypass') or 'not on PATH in this window (open a new terminal after installing)'}")
    print("\nAll set." if ok else "\nFix the item above, then try again.")
    return 0 if ok else 1


def _run_age(path):
    """Seconds since anything in a run folder last changed (the folder's own time does not
    change when a log inside it grows)."""
    newest = os.path.getmtime(path)
    for f in os.listdir(path):
        try:
            newest = max(newest, os.path.getmtime(os.path.join(path, f)))
        except OSError:
            pass
    return time.time() - newest


def _runs(sd, keep=15):
    """The runs folder; older runs beyond the last `keep` are removed. A run that is still
    going (an `.active` marker, as on Linux) or changed in the last day is never removed."""
    d = os.path.join(sd, "runs")
    os.makedirs(d, exist_ok=True)
    entries = []
    for x in os.listdir(d):
        try:
            entries.append((os.path.getmtime(os.path.join(d, x)), os.path.join(d, x)))
        except OSError:
            pass                        # removed by another run meanwhile
    entries.sort()
    for _, x in entries[:-keep] if len(entries) > keep else []:
        try:
            age = _run_age(x)
            if age < 86400 or (os.path.exists(os.path.join(x, ".active")) and age < 7 * 86400):
                continue                # a marker older than a week was left by a crash
        except OSError:
            continue
        shutil.rmtree(x, ignore_errors=True)
    return d


def _write_last(sd, log_path):
    with open(os.path.join(sd, "last-run.txt"), "w") as fh:
        fh.write(log_path + "\n")
