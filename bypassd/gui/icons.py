"""Program icons for the app tiles: the icon inside a program's .exe, as a PNG.

Windows only (user32/gdi32 through ctypes, no extra modules). Anything that fails returns None
and the page shows a letter instead.
"""
import ctypes
import struct
import sys
import zlib

IS_WINDOWS = sys.platform == "win32"


def png(rgba_rows, width, height):
    """A PNG from rows of RGBA bytes (top row first)."""
    raw = b"".join(b"\x00" + r for r in rgba_rows)

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def bgra_to_rgba_rows(bgra, width, height, mask=None):
    """Rows of RGBA from a top-down 32-bit BGRA bitmap. Old icons have no alpha channel: then
    the AND mask (also 32-bit, white = transparent) decides."""
    has_alpha = any(bgra[i] for i in range(3, len(bgra), 4))
    rows = []
    for y in range(height):
        row = bytearray(width * 4)
        for x in range(width):
            i = (y * width + x) * 4
            b, g, r, a = bgra[i], bgra[i + 1], bgra[i + 2], bgra[i + 3]
            if not has_alpha:
                a = 0 if (mask is not None and mask[i]) else 255
            row[x * 4:x * 4 + 4] = bytes((r, g, b, a))
        rows.append(bytes(row))
    return rows


def exe_icon_png(path, size=48):
    """The program's own icon at `size` pixels, as PNG bytes, or None."""
    if not IS_WINDOWS or not path:
        return None
    from ctypes import wintypes
    user32, gdi32 = ctypes.windll.user32, ctypes.windll.gdi32

    class ICONINFO(ctypes.Structure):
        _fields_ = [("fIcon", wintypes.BOOL), ("xHotspot", wintypes.DWORD), ("yHotspot", wintypes.DWORD),
                    ("hbmMask", wintypes.HBITMAP), ("hbmColor", wintypes.HBITMAP)]

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [("biSize", wintypes.DWORD), ("biWidth", ctypes.c_long), ("biHeight", ctypes.c_long),
                    ("biPlanes", wintypes.WORD), ("biBitCount", wintypes.WORD),
                    ("biCompression", wintypes.DWORD), ("biSizeImage", wintypes.DWORD),
                    ("biXPelsPerMeter", ctypes.c_long), ("biYPelsPerMeter", ctypes.c_long),
                    ("biClrUsed", wintypes.DWORD), ("biClrImportant", wintypes.DWORD)]

    hicon = wintypes.HICON()
    icon_id = wintypes.UINT()
    user32.PrivateExtractIconsW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                            ctypes.POINTER(wintypes.HICON), ctypes.POINTER(wintypes.UINT),
                                            wintypes.UINT, wintypes.UINT]
    got = user32.PrivateExtractIconsW(path, 0, size, size, ctypes.byref(hicon), ctypes.byref(icon_id), 1, 0)
    if got != 1 or not hicon:
        return None
    info = ICONINFO()
    hdc = None
    try:
        if not user32.GetIconInfo(hicon, ctypes.byref(info)) or not info.hbmColor:
            return None
        hdc = user32.GetDC(None)
        bmi = BITMAPINFOHEADER(biSize=ctypes.sizeof(BITMAPINFOHEADER), biWidth=size, biHeight=-size,
                               biPlanes=1, biBitCount=32, biCompression=0)
        color = ctypes.create_string_buffer(size * size * 4)
        if gdi32.GetDIBits(hdc, info.hbmColor, 0, size, color, ctypes.byref(bmi), 0) != size:
            return None
        mask = None
        if info.hbmMask:
            mbuf = ctypes.create_string_buffer(size * size * 4)
            bmi2 = BITMAPINFOHEADER(biSize=ctypes.sizeof(BITMAPINFOHEADER), biWidth=size, biHeight=-size,
                                    biPlanes=1, biBitCount=32, biCompression=0)
            if gdi32.GetDIBits(hdc, info.hbmMask, 0, size, mbuf, ctypes.byref(bmi2), 0) == size:
                mask = mbuf.raw
        return png(bgra_to_rgba_rows(color.raw, size, size, mask), size, size)
    except (OSError, ValueError, AttributeError):
        return None
    finally:
        if hdc:
            user32.ReleaseDC(None, hdc)
        for h in (info.hbmColor, info.hbmMask):
            if h:
                gdi32.DeleteObject(h)
        user32.DestroyIcon(hicon)
