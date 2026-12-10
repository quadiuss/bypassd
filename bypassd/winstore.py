"""Microsoft Store apps and "All apps".

Windows isolates apps from the Microsoft Store (Store, Xbox, Mail, Weather, Netflix and other
"packaged" apps in an AppContainer): they may not connect to programs on the same PC. With All
apps on, the Windows proxy setting points at Bypass on this PC, so those apps cannot reach
anything and go offline. Windows' own tool lifts that per app (CheckNetIsolation LoopbackExempt),
which needs administrator permission.

`allow()` exempts every Store app of this user in ONE elevated step (one Windows prompt) and
records exactly which ones it added; `undo()` removes those, and nothing else (exemptions made by
other tools, such as Fiddler's, stay).
"""
import json
import os
import re
import subprocess
import sys
import tempfile

IS_WINDOWS = sys.platform == "win32"
_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0
MAPPINGS = (r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion"
            r"\AppContainer\Mappings")
_SID = re.compile(r"^S-1-15-2(-\d+){7}$")


def appcontainers():
    """{sid: display name} of this user's Store apps."""
    if not IS_WINDOWS:
        return {}
    import winreg
    out = {}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, MAPPINGS) as k:
            i = 0
            while True:
                try:
                    sid = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                if not _SID.match(sid):
                    continue
                name = sid
                try:
                    with winreg.OpenKey(k, sid) as sk:
                        name = winreg.QueryValueEx(sk, "DisplayName")[0] or sid
                except OSError:
                    pass
                out[sid] = name if not name.startswith("@{") else sid
    except OSError:
        pass
    return out


def exempted(run=subprocess.run):
    """SIDs Windows currently lets connect to this PC (CheckNetIsolation -s, no admin)."""
    if not IS_WINDOWS:
        return set()
    try:
        r = run(["CheckNetIsolation.exe", "LoopbackExempt", "-s"], capture_output=True, text=True,
                errors="replace", creationflags=_NO_WINDOW, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return set()
    return set(re.findall(r"SID:\s*(S-1-15-2[-\d]+)", r.stdout or ""))


def _record(sd):
    return os.path.join(sd, "store-apps.json")


def recorded(sd):
    try:
        with open(_record(sd), encoding="utf-8") as fh:
            return set(json.load(fh).get("added", []))
    except (OSError, ValueError):
        return set()


def status(sd):
    """'allowed' (every Store app can reach Bypass), 'partly', 'off', or None (not Windows)."""
    if not IS_WINDOWS:
        return None
    apps = set(appcontainers())
    if not apps:
        return "allowed"
    have = exempted() & apps
    if have >= apps:
        return "allowed"
    return "partly" if recorded(sd) else "off"


def run_elevated(script_path, wait=600):
    """Run a PowerShell script as administrator (Windows asks). Returns the exit code, or
    None if the user said no / it could not start."""
    import ctypes
    from ctypes import wintypes

    class SEI(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                    ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR),
                    ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
                    ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                    ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR),
                    ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD),
                    ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]

    sei = SEI()
    sei.cbSize = ctypes.sizeof(SEI)
    sei.fMask = 0x40 | 0x400                       # NOCLOSEPROCESS | FLAG_NO_UI
    sei.lpVerb = "runas"
    sei.lpFile = "powershell.exe"
    sei.lpParameters = f'-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{script_path}"'
    sei.nShow = 0
    shell32, k32 = ctypes.windll.shell32, ctypes.windll.kernel32
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SEI)]
    if not shell32.ShellExecuteExW(ctypes.byref(sei)) or not sei.hProcess:
        return None                                # cancelled at the Windows prompt
    try:
        k32.WaitForSingleObject(sei.hProcess, wait * 1000)
        code = wintypes.DWORD()
        k32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
        return code.value
    finally:
        k32.CloseHandle(sei.hProcess)


def _change(sids, flag, runner=None):
    """Add (-a) or delete (-d) loopback exemptions for SIDs in one elevated step."""
    if not sids:
        return 0
    fd, path = tempfile.mkstemp(suffix=".ps1", prefix="bypass-store-")
    lines = [f"& CheckNetIsolation.exe LoopbackExempt {flag} '-p={sid}' | Out-Null" for sid in sorted(sids)
             if _SID.match(sid)]
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\r\n".join(lines) + "\r\nexit 0\r\n")
    try:
        return (runner or run_elevated)(path)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def allow(sd, runner=None, apps=None, already=None):
    """Exempt every Store app of this user. Returns 'allowed', 'declined' or 'failed'."""
    apps = set(appcontainers() if apps is None else apps)
    before = exempted() if already is None else set(already)
    todo = apps - before
    if not todo:
        return "allowed"
    rc = _change(todo, "-a", runner)
    if rc is None:
        return "declined"
    added = (exempted() & todo) if already is None else todo
    os.makedirs(sd, exist_ok=True)
    with open(_record(sd), "w", encoding="utf-8") as fh:
        json.dump({"added": sorted(recorded(sd) | added)}, fh)
    return "allowed" if rc == 0 else "failed"


def undo(sd, runner=None):
    """Remove the exemptions Bypass added (and only those). 'off', 'declined' or 'failed'."""
    mine = recorded(sd)
    if not mine:
        return "off"
    rc = _change(mine, "-d", runner)
    if rc is None:
        return "declined"
    try:
        os.unlink(_record(sd))
    except OSError:
        pass
    return "off" if rc == 0 else "failed"
