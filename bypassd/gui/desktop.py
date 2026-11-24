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


def open_window(url, profile_dir, size=(1040, 760)):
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
    exe = sys.executable
    w = os.path.join(os.path.dirname(exe), "pythonw.exe")
    if os.path.exists(w):
        exe = w
    return f'"{exe}" -m bypassd.gui'


def signin_get(reg=None):
    if not IS_WINDOWS and reg is None:
        return False
    from ..winlaunch import WinReg
    return bool((reg or WinReg()).get_run(SIGNIN_NAME))


def signin_set(on, reg=None):
    from ..winlaunch import WinReg
    (reg or WinReg()).set_run(SIGNIN_NAME, gui_command() if on else None)
