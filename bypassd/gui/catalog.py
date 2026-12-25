"""The apps the desktop app offers, and how each one is connected to Bypass.

Scope is what the app explains before starting:
  app     only this program goes through Bypass (a browser flag, or proxy variables)
  system  the Windows proxy setting is used while it runs: other programs that follow that
          setting go through Bypass too (unblocked sites still connect directly)
"""
import ntpath
import os
import shutil
import sys

from .. import winlaunch

IS_WINDOWS = sys.platform == "win32"

# id, name, what to look for, command passed to bypass
_WINDOWS = [
    ("steam", "Steam", winlaunch.find_steam, ["@steam"]),
    ("roblox", "Roblox", winlaunch.find_roblox, ["@roblox"]),
    ("chrome", "Chrome", lambda: winlaunch.locate("chrome"), None),
    ("msedge", "Edge", lambda: winlaunch.locate("msedge"), None),
    ("firefox", "Firefox", lambda: winlaunch.locate("firefox"), None),
    ("brave", "Brave", lambda: winlaunch.locate("brave"), None),
]
_LINUX = [
    ("steam", "Steam", lambda: shutil.which("steam"), None),
    ("chrome", "Chrome", lambda: shutil.which("google-chrome") or shutil.which("google-chrome-stable"), None),
    ("chromium", "Chromium", lambda: shutil.which("chromium") or shutil.which("chromium-browser"), None),
    ("firefox", "Firefox", lambda: shutil.which("firefox"), None),
    ("brave", "Brave", lambda: shutil.which("brave") or shutil.which("brave-browser"), None),
]

SCOPE_TEXT = {
    "app": "Only {name} goes through Bypass. Other apps aren't affected.",
    "env": "Only {name} goes through Bypass, if it supports proxy settings (most command-line "
           "tools and many apps do). Other apps aren't affected.",
    "system": "{name} only follows the Windows proxy setting, so Bypass turns that setting on while "
              "{name} runs. Other apps that follow it (for example a browser you open normally) "
              "will also go through Bypass meanwhile; sites that aren't blocked still connect "
              "normally. Your own setting is put back exactly when you stop.",
    "namespace": "Only {name} goes through Bypass, in its own private network.",
}


def gui_program(path):
    """A Windows GUI program bypass has no special knowledge of: it is started with the
    Windows proxy setting (--system), which such programs follow; the proxy variables used
    for unknown programs reach only console tools."""
    return (IS_WINDOWS and winlaunch.capture_mode(path) == "env"
            and winlaunch.pe_subsystem(path) == 2)


def scope_of(path, force_system=False):
    """('app' | 'system', text key) for a program path."""
    if not IS_WINDOWS:
        return "app", "namespace"
    mode = winlaunch.capture_mode(path, force_system or gui_program(path))
    if mode == "system":
        return "system", "system"
    return "app", "app" if mode == "flag" else "env"


def describe(name, path, force_system=False):
    scope, key = scope_of(path, force_system)
    return {"scope": scope, "scope_text": SCOPE_TEXT[key].format(name=name)}


def app_key(path):
    return winlaunch.app_key(path) if IS_WINDOWS else os.path.basename(path).lower()


def installed():
    """The known apps found on this PC."""
    out = []
    for app_id, name, find, cmd in (_WINDOWS if IS_WINDOWS else _LINUX):
        try:
            path = find()
        except OSError:
            path = None
        if not path:
            continue
        out.append({"id": app_id, "name": name, "path": path, "cmd": cmd or [path],
                    "key": app_key(path), **describe(name, path)})
    return out


def nice_name(path):
    """The name people know a program by."""
    from .sessions import _NICE
    exe = app_key(path)
    return _NICE.get(exe) or {k: n for k, n in winlaunch.SINGLE_INSTANCE.items()}.get(exe) or friendly_name(path)


def friendly_name(path):
    base = ntpath.basename(path) if IS_WINDOWS else os.path.basename(path)
    stem = base[:-4] if base.lower().endswith(".exe") else base
    return stem[:1].upper() + stem[1:] if stem else "App"


def validate_path(path):
    """A program the user picked or typed: None if usable, else why not."""
    if not path or not isinstance(path, str):
        return "Choose a program first."
    if "\0" in path or len(path) > 1024:
        return "That isn't a valid file path."
    if not os.path.isfile(path):
        return "That file doesn't exist (or isn't a program file)."
    if IS_WINDOWS and not path.lower().endswith((".exe", ".com", ".bat", ".cmd")):
        return "Choose a program file (.exe)."
    if not IS_WINDOWS and not os.access(path, os.X_OK):
        return "That file isn't a program (it isn't executable)."
    return None
