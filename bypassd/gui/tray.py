"""The icon in the Windows notification area ("system tray"), through ctypes.

It exists so that closing the window does not turn Bypass off by surprise, and so that Bypass is
never running without something on screen saying so. Click: open the window. Right click: a menu.
All Windows calls happen on one thread, which owns the hidden window and its message loop.
"""
import ctypes
import os
import sys
import threading

IS_WINDOWS = sys.platform == "win32"
WM_TRAY, WM_CALL = 0x8001, 0x8002
CLASS_NAME = "BypassTray"


def icon_file(on):
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "static",
                        "tray-on.ico" if on else "tray-off.ico")


class Tray:
    """menu: a function returning [(text, function) or None for a line] for the right-click menu."""

    def __init__(self, on_open, menu, on_session_end=None):
        self.on_open, self.menu, self.on_session_end = on_open, menu, on_session_end
        self.hwnd = None
        self.on, self.tip = False, "Bypass is off"
        self._balloon = None
        self._ready = threading.Event()

    # ---------------------------------------------------------------- called from any thread

    def start(self):
        """Show the icon. True once Windows accepted it."""
        if not IS_WINDOWS:
            return False
        threading.Thread(target=self._run, daemon=True).start()
        self._ready.wait(10)
        return self.hwnd is not None

    def update(self, on, tip):
        if (on, tip) != (self.on, self.tip):
            self.on, self.tip = on, tip
            self._post(1)

    def balloon(self, title, text):
        self._balloon = (title, text)
        self._post(2)

    def stop(self):
        self._post(3)

    def _post(self, what):
        if self.hwnd:
            self.u32.PostMessageW(self.hwnd, WM_CALL, what, 0)

    # ---------------------------------------------------------------- the tray thread

    def _run(self):
        try:
            self._setup()
        except (OSError, AttributeError, ValueError):
            self.hwnd = None
        finally:
            self._ready.set()
        if not self.hwnd:
            return
        msg = self.w.MSG()
        while self.u32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            self.u32.TranslateMessage(ctypes.byref(msg))
            self.u32.DispatchMessageW(ctypes.byref(msg))

    def _setup(self):
        from ctypes import wintypes as w
        self.w = w
        # Own library objects: argtypes set here must not affect other users of ctypes.windll.
        self.u32 = u = ctypes.WinDLL("user32", use_last_error=True)
        self.shell = ctypes.WinDLL("shell32", use_last_error=True)
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        LRESULT = ctypes.c_ssize_t
        self.PROC = ctypes.WINFUNCTYPE(LRESULT, w.HWND, w.UINT, w.WPARAM, w.LPARAM)

        class WNDCLASS(ctypes.Structure):
            _fields_ = [("style", w.UINT), ("lpfnWndProc", self.PROC), ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int), ("hInstance", w.HINSTANCE), ("hIcon", w.HANDLE),
                        ("hCursor", w.HANDLE), ("hbrBackground", w.HANDLE),
                        ("lpszMenuName", w.LPCWSTR), ("lpszClassName", w.LPCWSTR)]

        class NID(ctypes.Structure):
            _fields_ = [("cbSize", w.DWORD), ("hWnd", w.HWND), ("uID", w.UINT), ("uFlags", w.UINT),
                        ("uCallbackMessage", w.UINT), ("hIcon", w.HANDLE), ("szTip", ctypes.c_wchar * 128),
                        ("dwState", w.DWORD), ("dwStateMask", w.DWORD), ("szInfo", ctypes.c_wchar * 256),
                        ("uVersion", w.UINT), ("szInfoTitle", ctypes.c_wchar * 64),
                        ("dwInfoFlags", w.DWORD), ("guidItem", ctypes.c_byte * 16), ("hBalloonIcon", w.HANDLE)]
        self.NID = NID

        u.DefWindowProcW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
        u.DefWindowProcW.restype = LRESULT
        u.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASS)]
        u.CreateWindowExW.argtypes = [w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, ctypes.c_int, ctypes.c_int,
                                      ctypes.c_int, ctypes.c_int, w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID]
        u.CreateWindowExW.restype = w.HWND
        u.DestroyWindow.argtypes = [w.HWND]
        u.PostMessageW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
        u.GetMessageW.argtypes = [ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT]
        u.TranslateMessage.argtypes = u.DispatchMessageW.argtypes = [ctypes.POINTER(w.MSG)]
        u.LoadImageW.argtypes = [w.HINSTANCE, w.LPCWSTR, w.UINT, ctypes.c_int, ctypes.c_int, w.UINT]
        u.LoadImageW.restype = w.HANDLE
        u.RegisterWindowMessageW.argtypes = [w.LPCWSTR]
        u.CreatePopupMenu.restype = w.HMENU
        u.AppendMenuW.argtypes = [w.HMENU, w.UINT, ctypes.c_size_t, w.LPCWSTR]
        u.TrackPopupMenu.argtypes = [w.HMENU, w.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, w.HWND, w.LPVOID]
        u.DestroyMenu.argtypes = [w.HMENU]
        u.SetForegroundWindow.argtypes = [w.HWND]
        u.GetCursorPos.argtypes = [ctypes.POINTER(w.POINT)]
        self.shell.Shell_NotifyIconW.argtypes = [w.DWORD, ctypes.POINTER(NID)]
        k.GetModuleHandleW.argtypes = [w.LPCWSTR]
        k.GetModuleHandleW.restype = w.HMODULE

        inst = k.GetModuleHandleW(None)
        self._proc = self.PROC(self._message)              # kept: Windows calls it later
        cls = WNDCLASS(lpfnWndProc=self._proc, hInstance=inst, lpszClassName=CLASS_NAME)
        u.RegisterClassW(ctypes.byref(cls))
        size = u.GetSystemMetrics(49)                       # small-icon width at this display scale
        self.icons = {on: u.LoadImageW(None, icon_file(on), 1, size, size, 0x10) for on in (True, False)}
        self._taskbar_created = u.RegisterWindowMessageW("TaskbarCreated")
        hwnd = u.CreateWindowExW(0, CLASS_NAME, "Bypass", 0, 0, 0, 0, 0, None, None, inst, None)
        if not hwnd:
            raise OSError("no window")
        self.hwnd = hwnd
        if not self._notify(0):
            u.DestroyWindow(hwnd)
            self.hwnd = None

    def _notify(self, action, balloon=None):
        n = self.NID()
        n.cbSize = ctypes.sizeof(self.NID)
        n.hWnd, n.uID = self.hwnd, 1
        n.uFlags = 0x1 | 0x2 | 0x4                          # message, icon, tip
        n.uCallbackMessage = WM_TRAY
        n.hIcon = self.icons.get(self.on)
        n.szTip = self.tip[:127]
        if balloon:
            n.uFlags |= 0x10
            n.szInfoTitle, n.szInfo = balloon[0][:63], balloon[1][:255]
            n.dwInfoFlags = 0x4 | 0x10                      # our own icon, no sound
        return bool(self.shell.Shell_NotifyIconW(action, ctypes.byref(n)))

    def _message(self, hwnd, msg, wp, lp):
        try:
            if msg == WM_TRAY:
                if lp in (0x202, 0x405):                    # left click; click on the balloon
                    self._later(self.on_open)
                elif lp == 0x205:
                    self._show_menu(hwnd)
                return 0
            if msg == WM_CALL:
                if wp == 1:
                    self._notify(1)
                elif wp == 2 and self._balloon:
                    self._notify(1, self._balloon)
                elif wp == 3:
                    self._notify(2)
                    self.u32.DestroyWindow(hwnd)
                return 0
            if msg == self._taskbar_created:                # Explorer restarted: icons are gone
                self._notify(0)
                return 0
            if msg == 0x16 and wp and self.on_session_end:  # WM_ENDSESSION: signing out
                self.on_session_end()
                return 0
            if msg == 0x2:                                  # WM_DESTROY
                self.hwnd = None
                self.u32.PostQuitMessage(0)
                return 0
        except Exception:                                   # noqa: BLE001 - never raise into Windows
            return 0
        return self.u32.DefWindowProcW(hwnd, msg, wp, lp)

    @staticmethod
    def _later(fn):
        threading.Thread(target=fn, daemon=True).start()

    def _show_menu(self, hwnd):
        items = self.menu()
        m = self.u32.CreatePopupMenu()
        for i, it in enumerate(items, 1):
            self.u32.AppendMenuW(m, 0x800 if it is None else 0, i, it[0] if it else None)
        pt = self.w.POINT()
        self.u32.GetCursorPos(ctypes.byref(pt))
        self.u32.SetForegroundWindow(hwnd)                  # or the menu would not close on a click away
        picked = self.u32.TrackPopupMenu(m, 0x100 | 0x2, pt.x, pt.y, 0, hwnd, None)
        self.u32.PostMessageW(hwnd, 0, 0, 0)
        self.u32.DestroyMenu(m)
        if picked and items[picked - 1]:
            self._later(items[picked - 1][1])
