"""Small pieces of the desktop around the app: its window, the file picker, showing a file
in Explorer, and the "open Bypass when I sign in" entry.

The window is the page served by bypassd.gui.server, shown by Microsoft Edge in app mode
(one window, no tabs or address bar). Edge's engine (WebView2) is part of every Windows 10 and
11, so nothing has to be installed; it runs with its own profile folder, so it is separate from
the user's own Edge, and with no proxy, so it always reaches the app on this PC.
"""
import os
import shutil
import subprocess
import sys
import webbrowser

IS_WINDOWS = sys.platform == "win32"
NO_WINDOW = 0x08000000 if IS_WINDOWS else 0


def app_window_browser():
    """A Chromium-family browser that can show an app window, or None."""
    from .. import winlaunch
    if IS_WINDOWS:
        for key in ("msedge", "chrome", "brave"):
            path = winlaunch.locate(key)
            if path:
                return path
        return None
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable",
                 "brave", "brave-browser", "microsoft-edge"):
        path = shutil.which(name)
        if path:
            return path
    return None


def focus_window(profile_dir):
    """Bring the app's window to the front if it is open. False if there is none (or on Linux)."""
    if not IS_WINDOWS:
        return False
    import ctypes
    from ..winlaunch import command_line
    mark = os.path.basename(profile_dir).lower()
    u = ctypes.WinDLL("user32")
    for hwnd, pid, title, cls in _windows():
        if cls.startswith("Chrome_WidgetWin") and title and mark in command_line(pid).lower():
            if u.IsIconic(ctypes.c_void_p(hwnd)):
                u.ShowWindow(ctypes.c_void_p(hwnd), 9)          # SW_RESTORE
            u.SetForegroundWindow(ctypes.c_void_p(hwnd))
            return True
    return False


def _windows():
    """[(handle, pid, title, class)] of the visible top-level windows."""
    import ctypes
    from ctypes import wintypes as w
    u = ctypes.WinDLL("user32")
    out = []
    PROC = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
    u.EnumWindows.argtypes = [PROC, w.LPARAM]
    for fn in (u.GetWindowTextW, u.GetClassNameW):
        fn.argtypes = [w.HWND, w.LPWSTR, ctypes.c_int]
    u.GetWindowThreadProcessId.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]
    u.IsWindowVisible.argtypes = [w.HWND]

    def each(hwnd, _lp):
        if u.IsWindowVisible(hwnd):
            title, cls = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(128)
            pid = w.DWORD()
            u.GetWindowTextW(hwnd, title, 256)
            u.GetClassNameW(hwnd, cls, 128)
            u.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            out.append((hwnd, pid.value, title.value, cls.value))
        return True

    u.EnumWindows(PROC(each), 0)
    return out


# Parts of Windows and Bypass itself: not programs anyone would exclude.
_NOT_APPS = {"explorer.exe", "applicationframehost.exe", "textinputhost.exe", "systemsettings.exe",
             "shellexperiencehost.exe", "searchhost.exe", "startmenuexperiencehost.exe", "lockapp.exe",
             "python.exe", "pythonw.exe"}


def open_programs():
    """[{exe, path}] of the programs with a window open now, for the "exclude an app" list."""
    if not IS_WINDOWS:
        return []
    from ..winlaunch import GUI_WINDOW_MARK, command_line
    from ..wintcp import process_image
    out, seen = [], set()
    for _h, pid, title, _c in _windows():
        path = process_image(pid) if title and pid else None
        exe = path.rsplit("\\", 1)[-1].lower() if path else ""
        if not exe or exe in seen or exe in _NOT_APPS or GUI_WINDOW_MARK in command_line(pid).lower():
            continue
        seen.add(exe)
        out.append({"exe": exe, "path": path})
    return out


def network_domain():
    """The domain the current network announces for itself (DHCP), such as example.edu, or None."""
    names = []
    if IS_WINDOWS:
        import winreg
        root = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root) as k:
                names.append(winreg.QueryValueEx(k, "DhcpDomain")[0])
        except OSError:
            pass
    else:
        try:
            with open("/etc/resolv.conf") as fh:
                names += [w for ln in fh if ln.startswith(("search", "domain")) for w in ln.split()[1:]]
        except OSError:
            pass
    from ..exclusions import normalise_site
    for n in names:
        try:
            site = normalise_site(n)
        except ValueError:
            continue
        if not site.endswith((".local", ".lan", ".home", ".internal", ".arpa", ".localdomain")):
            return site
    return None


def open_window(url, profile_dir, size=(940, 720)):
    """Show the app. Returns the window's process (its exit = the window was closed), or None
    if the page was opened in the default browser instead."""
    exe = app_window_browser()
    if exe:
        os.makedirs(profile_dir, exist_ok=True)
        args = [exe, f"--app={url}", f"--user-data-dir={profile_dir}", "--no-first-run",
                "--no-default-browser-check", "--no-proxy-server", "--disable-sync",
                "--disable-extensions", "--disable-features=Translate,msEdgeSidebar",
                f"--window-size={size[0]},{size[1]}"]
        try:
            return subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, creationflags=NO_WINDOW)
        except OSError:
            pass
    webbrowser.open(url)
    return None


def choose_program():
    """The native "Open" dialog for a program file. Returns a path, "" if cancelled, or None
    if no dialog is available (the page then asks for the path as text)."""
    if IS_WINDOWS:
        return _win_open_dialog()
    for tool, args in (("zenity", ["--file-selection", "--title=Choose a program"]),
                       ("kdialog", ["--getopenfilename", os.path.expanduser("~")])):
        if shutil.which(tool):
            r = subprocess.run([tool, *args], capture_output=True, text=True)
            return r.stdout.strip() if r.returncode == 0 else ""
    return None


def _win_open_dialog():
    import ctypes
    from ctypes import wintypes

    class OFN(ctypes.Structure):
        _fields_ = [("lStructSize", wintypes.DWORD), ("hwndOwner", wintypes.HWND),
                    ("hInstance", wintypes.HINSTANCE), ("lpstrFilter", wintypes.LPCWSTR),
                    ("lpstrCustomFilter", wintypes.LPWSTR), ("nMaxCustFilter", wintypes.DWORD),
                    ("nFilterIndex", wintypes.DWORD), ("lpstrFile", wintypes.LPWSTR),
                    ("nMaxFile", wintypes.DWORD), ("lpstrFileTitle", wintypes.LPWSTR),
                    ("nMaxFileTitle", wintypes.DWORD), ("lpstrInitialDir", wintypes.LPCWSTR),
                    ("lpstrTitle", wintypes.LPCWSTR), ("Flags", wintypes.DWORD),
                    ("nFileOffset", wintypes.WORD), ("nFileExtension", wintypes.WORD),
                    ("lpstrDefExt", wintypes.LPCWSTR), ("lCustData", wintypes.LPARAM),
                    ("lpfnHook", ctypes.c_void_p), ("lpTemplateName", wintypes.LPCWSTR),
                    ("pvReserved", ctypes.c_void_p), ("dwReserved", wintypes.DWORD),
                    ("FlagsEx", wintypes.DWORD)]

    buf = ctypes.create_unicode_buffer(1024)
    ofn = OFN()
    ofn.lStructSize = ctypes.sizeof(OFN)
    # The foreground window is the app's own window (the click came from it): owner of the dialog.
    ofn.hwndOwner = ctypes.windll.user32.GetForegroundWindow()
    ofn.lpstrFilter = "Programs (*.exe)\0*.exe\0All files\0*.*\0\0"
    ofn.lpstrFile = ctypes.cast(buf, wintypes.LPWSTR)
    ofn.nMaxFile = len(buf)
    ofn.lpstrTitle = "Choose a program to run through Bypass"
    ofn.lpstrInitialDir = os.environ.get("ProgramFiles", "C:\\")
    # OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER | OFN_DONTADDTORECENT
    ofn.Flags = 0x1000 | 0x800 | 0x8 | 0x80000 | 0x2000000
    try:
        if ctypes.windll.comdlg32.GetOpenFileNameW(ctypes.byref(ofn)):
            return buf.value
        return ""
    except (AttributeError, OSError):
        return None


def reveal(path):
    """Show a file in Explorer (or the folder in the Linux file manager)."""
    if IS_WINDOWS:
        subprocess.Popen(["explorer", f"/select,{os.path.normpath(path)}"])
    else:
        opener = shutil.which("xdg-open")
        if opener:
            subprocess.Popen([opener, os.path.dirname(path)], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)


# Links the app may open in the user's browser: nothing else (no URL comes from a page).
LINKS = {"tor": "https://www.torproject.org/download/tor/"}


def open_link(name):
    url = LINKS.get(name)
    if url:
        webbrowser.open(url)
    return bool(url)


# ---------------------------------------------------------------------------- sign-in entry

SIGNIN_NAME = "Bypass"


def gui_command():
    """At sign-in: no window, Bypass on, the icon by the clock."""
    exe = sys.executable
    w = os.path.join(os.path.dirname(exe), "pythonw.exe")
    if os.path.exists(w):
        exe = w
    return f'"{exe}" -m bypassd.gui --background'


def signin_get(reg=None):
    if not IS_WINDOWS and reg is None:
        return False
    from ..winlaunch import WinReg
    return bool((reg or WinReg()).get_run(SIGNIN_NAME))


def signin_set(on, reg=None):
    from ..winlaunch import WinReg
    (reg or WinReg()).set_run(SIGNIN_NAME, gui_command() if on else None)
