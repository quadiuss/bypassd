"""Install or remove the Windows bundle (bypass-windows.zip) for the current user. No admin.

The bundle is a folder with the official embeddable Python (signed by the Python Software
Foundation), the bypassd code, and two small .cmd files:

    Install.cmd     -> python\\python.exe -m bypassd install
    bypass.cmd      -> python\\python.exe -m bypassd %*

`install` copies the folder to %LOCALAPPDATA%\\Programs\\bypass, adds that folder to the user's
PATH (registry, not setx, which cuts long PATHs at 1024 characters), and adds Start-menu
shortcuts. `bypass uninstall` undoes all of it; settings in %APPDATA%\\bypassd are kept.
"""
import ctypes
import os
import shutil
import subprocess
import sys

APP_NAME = "bypass"


def dest_dir():
    return os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~\\AppData\\Local"),
                        "Programs", APP_NAME)


def bundle_dir():
    """The bundle folder this Python runs from (python\\ is one level below it)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(sys.executable)))


def start_menu_dir():
    return os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~\\AppData\\Roaming"),
                        "Microsoft", "Windows", "Start Menu", "Programs", "bypass")


# ---------------------------------------------------------------------------- PATH

def _env_key(write=False):
    import winreg
    access = winreg.KEY_READ | (winreg.KEY_SET_VALUE if write else 0)
    return winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, access)


def _get_user_path():
    import winreg
    try:
        with _env_key() as k:
            val, typ = winreg.QueryValueEx(k, "Path")
            return val, typ
    except OSError:
        return "", winreg.REG_EXPAND_SZ


def _same(a, b):
    norm = lambda p: os.path.normcase(os.path.normpath(os.path.expandvars(p.strip().strip('"'))))  # noqa: E731
    return norm(a) == norm(b)


def path_add(folder):
    import winreg
    cur, typ = _get_user_path()
    parts = [p for p in cur.split(";") if p.strip()]
    if any(_same(p, folder) for p in parts):
        return False
    parts.append(folder)
    with _env_key(write=True) as k:
        # keep REG_EXPAND_SZ so entries like %USERPROFILE%\\... keep working
        winreg.SetValueEx(k, "Path", 0, typ if typ in (winreg.REG_SZ, winreg.REG_EXPAND_SZ)
                          else winreg.REG_EXPAND_SZ, ";".join(parts))
    _broadcast_env_change()
    return True


def path_remove(folder):
    import winreg
    cur, typ = _get_user_path()
    parts = [p for p in cur.split(";") if p.strip()]
    kept = [p for p in parts if not _same(p, folder)]
    if len(kept) == len(parts):
        return False
    with _env_key(write=True) as k:
        winreg.SetValueEx(k, "Path", 0, typ, ";".join(kept))
    _broadcast_env_change()
    return True


def _broadcast_env_change():
    """Tell Explorer (and new terminals it starts) that PATH changed."""
    try:
        result = ctypes.c_ulong()
        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000,
                                                 ctypes.byref(result))
    except (AttributeError, OSError):
        pass


# ---------------------------------------------------------------------------- shortcuts

def _shortcut(lnk, target, args, workdir, desc, icon=None):
    ps = ("$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:BP_LNK);"
          "$s.TargetPath=$env:BP_TARGET;$s.Arguments=$env:BP_ARGS;$s.WorkingDirectory=$env:BP_DIR;"
          "$s.Description=$env:BP_DESC;if($env:BP_ICON){$s.IconLocation=$env:BP_ICON};$s.Save()")
    env = dict(os.environ, BP_LNK=lnk, BP_TARGET=target, BP_ARGS=args, BP_DIR=workdir, BP_DESC=desc,
               BP_ICON=icon if icon and os.path.exists(icon) else "")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], env=env,
                           capture_output=True, text=True, creationflags=0x08000000, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0 and os.path.exists(lnk)


def make_shortcuts(dest):
    from . import winlaunch
    menu = start_menu_dir()
    os.makedirs(menu, exist_ok=True)
    cmd = os.path.join(dest, "bypass.cmd")
    made = []
    pyw = os.path.join(dest, "python", "pythonw.exe")
    if os.path.exists(pyw) and _shortcut(os.path.join(menu, "Bypass.lnk"), pyw, "-m bypassd.gui", dest,
                                         "Run apps through a connection that works",
                                         icon=os.path.join(dest, "bypass.ico")):
        made.append("Bypass")
    items = [("Bypass on", "on", "Bypass on for programs that follow the Windows proxy setting"),
             ("Bypass off", "off", "Undo the Windows proxy setting if a bypass run was killed")]
    if winlaunch.find_roblox():
        items.insert(0, ("Roblox (bypass)", "roblox", "Roblox through bypass"))
    if winlaunch.find_steam():
        items.insert(0, ("Steam (bypass)", "steam", "Steam through bypass"))
    for name, args, desc in items:
        if _shortcut(os.path.join(menu, name + ".lnk"), cmd, args, dest, desc):
            made.append(name)
    return made


# ---------------------------------------------------------------------------- install

def install():
    src, dest = bundle_dir(), dest_dir()
    if not os.path.isfile(os.path.join(src, "bypass.cmd")):
        sys.exit("bypass: run Install.cmd from the unzipped bypass-windows folder.")
    if not _same(src, dest):
        if os.path.isdir(dest):
            try:
                shutil.rmtree(os.path.join(dest, "app"))
            except OSError:
                sys.exit("bypass: an older bypass is still running. Close every bypass window, "
                         "then run Install.cmd again.")
        shutil.copytree(src, dest, dirs_exist_ok=True)
        print(f"Installed to {dest}")
    added = path_add(dest)
    print("Added bypass to your PATH." if added else "bypass is already on your PATH.")
    made = make_shortcuts(dest)
    if made:
        print("Start menu > bypass: " + ", ".join(made))
    subprocess.run([os.path.join(dest, "python", "python.exe"), "-m", "bypassd", "doctor"])
    print("\nOpen a NEW terminal (PowerShell or cmd), then try:\n"
          "  bypass roblox     bypass steam     bypass chrome     bypass on")
    return 0


def installed_by_setup(folder=None):
    """True if Bypass-Setup.exe installed this folder (it then owns uninstalling it)."""
    return os.path.isfile(os.path.join(folder or dest_dir(), "unins000.exe"))


def _quit_gui():
    """Ask a running desktop app to stop its sessions and close (they restore what they set)."""
    try:
        from .gui.__main__ import main as gui_main
        gui_main(["--quit"])
    except Exception:                   # noqa: BLE001 - uninstalling must go on regardless
        pass


def _undo_changes(out=print):
    """Everything bypass may have changed for this user, put back (idempotent)."""
    from . import winlaunch, winrelay
    _quit_gui()
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        winlaunch.turn_off()
        winlaunch.autostart_off(quiet=True)
    if winrelay.off(winlaunch.state_dir(), out=out) != 0:
        out("bypass: the relay certificate could not be removed; see above.")
    undo_store_apps(out)
    try:
        from .gui import desktop
        desktop.signin_set(False)
    except OSError:
        pass


def undo_store_apps(out=print):
    """Remove the Store-app exemptions Bypass added (Windows asks for permission). The record
    is kept with the settings if that does not happen, so it can be undone later."""
    try:
        from . import winlaunch, winstore
        cfg_dir = os.path.dirname(winlaunch.config_path())
        if not winstore.recorded(cfg_dir):
            return
        out("bypass: removing the permission Microsoft Store apps had to reach Bypass "
            "(Windows asks for administrator permission)...")
        r = winstore.undo(cfg_dir)
        if r not in ("off", "nothing"):
            out("bypass: that was not undone; it stays recorded in %APPDATA%\\bypassd and can be\n"
                "        undone by installing Bypass again: Settings > Microsoft Store apps > Undo.")
    except OSError:
        pass


def register(add_path):
    """Run by Bypass-Setup.exe after copying the files: the `bypass` command (optional) and
    no leftovers from a zip install of an older version (its own Start-menu folder)."""
    dest = dest_dir()
    if add_path:
        path_add(dest)
    else:
        path_remove(dest)
    shutil.rmtree(start_menu_dir(), ignore_errors=True)
    return 0


def unregister():
    """Run by the uninstaller before it removes the files: undo every change, then remove
    bypass's own working files (logs, runs, the relay CA, the app window's profile).
    Settings in %APPDATA%\bypassd are removed only if the user agrees (asked by the setup)."""
    from . import winlaunch
    _undo_changes(out=lambda *_: None)
    path_remove(dest_dir())
    shutil.rmtree(start_menu_dir(), ignore_errors=True)
    shutil.rmtree(winlaunch.state_dir(), ignore_errors=True)
    return 0


def uninstall():
    dest = dest_dir()
    if installed_by_setup(dest) and _same(bundle_dir(), dest):
        print("Bypass was installed with Bypass-Setup. Remove it in Windows Settings > Apps >\n"
              "Installed apps > Bypass > Uninstall.")
        return 1
    _quit_gui()
    from . import winlaunch
    winlaunch.turn_off()
    winlaunch.autostart_off(quiet=True)
    from . import winrelay
    winrelay.off(winlaunch.state_dir(), out=lambda *_: None)
    try:
        from .gui import desktop
        desktop.signin_set(False)
    except OSError:
        pass
    undo_store_apps()
    if path_remove(dest):
        print("Removed bypass from your PATH.")
    shutil.rmtree(start_menu_dir(), ignore_errors=True)
    print("Removed the Start menu shortcuts.")
    if os.path.isdir(dest):
        if _same(bundle_dir(), dest):
            # This Python runs from the folder being removed: delete it after we exit.
            subprocess.Popen(f'cmd /c ping -n 3 127.0.0.1 >nul & rmdir /s /q "{dest}"',
                             creationflags=0x08000000 | 0x00000008)   # no window, detached
        else:
            shutil.rmtree(dest, ignore_errors=True)
        print(f"Removed {dest}")
    print(r"Settings (%APPDATA%\bypassd) and logs (%LOCALAPPDATA%\bypassd) were kept.")
    return 0


def main(argv):
    cmd = argv[0] if argv else ""
    if cmd == "install":
        return install()
    if cmd == "uninstall":
        return uninstall()
    if cmd == "register":
        return register("--path" in argv)
    if cmd == "unregister":
        return unregister()
    sys.exit(f"unknown command {cmd}")
