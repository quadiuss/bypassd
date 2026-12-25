#!/usr/bin/env bash
# Builds the two self-contained files:
#
#   dist/bypass-linux.pyz     one file. Install: python3 bypass-linux.pyz install
#   dist/bypass-windows.zip   unzip, double-click Install.cmd. Python is included.
#
# The Windows bundle uses the official embeddable Python from python.org, checked against a
# pinned SHA-256 and cached in ~/.cache/bypassd-build (downloaded once).
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$REPO/dist"
VER="$(sed -n 's/^version = "\(.*\)"/\1/p' "$REPO/pyproject.toml")"
PYVER=3.12.10
PYZIP="python-$PYVER-embed-amd64.zip"
PYSHA=4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/bypassd-build"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT" "$CACHE"

copy_package() {   # $1 = destination folder that will contain bypassd/
  mkdir -p "$1/bypassd/gui/static"
  cp "$REPO"/bypassd/*.py "$REPO/bypassd/defaults.json" "$1/bypassd/"
  cp "$REPO"/bypassd/gui/*.py "$1/bypassd/gui/"
  cp "$REPO"/bypassd/gui/static/* "$1/bypassd/gui/static/"
  # Sites excluded from the start in the builds for one particular network (a build setting,
  # not part of the source): BYPASS_EXCLUDE_SITES="example.edu another.example"
  if [ -n "${BYPASS_EXCLUDE_SITES:-}" ]; then
    python3 -I - "$1/bypassd/defaults.json" $BYPASS_EXCLUDE_SITES <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d["exclude"]["sites"] = sys.argv[2:]
json.dump(d, open(sys.argv[1], "w"), indent=2)
PY
  fi
}

# ---------------------------------------------------------------- Linux: one .pyz file
copy_package "$WORK/pyz"
cat > "$WORK/pyz/__main__.py" <<'EOF'
import os, runpy, sys
os.environ["BYPASSD_BUNDLE"] = os.path.abspath(sys.argv[0])   # this .pyz file (install copies it)
runpy.run_module("bypassd", run_name="__main__", alter_sys=True)
EOF
python3 -m zipapp "$WORK/pyz" -p "/usr/bin/env python3" -c -o "$OUT/bypass-linux.pyz"
chmod 755 "$OUT/bypass-linux.pyz"

# ---------------------------------------------------------------- Windows: zip with Python
if [ ! -f "$CACHE/$PYZIP" ]; then
  curl -fsSL -o "$CACHE/$PYZIP.part" "https://www.python.org/ftp/python/$PYVER/$PYZIP"
  mv "$CACHE/$PYZIP.part" "$CACHE/$PYZIP"
fi
echo "$PYSHA  $CACHE/$PYZIP" | sha256sum -c --quiet - || { echo "embeddable Python checksum mismatch" >&2; exit 1; }

W="$WORK/win/bypass"
mkdir -p "$W/python" "$W/app"
python3 -I -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$CACHE/$PYZIP" "$W/python"
# Python's search path: its own stdlib zip, its folder, and our code in ..\app
printf 'python312.zip\r\n.\r\n..\\app\r\n' > "$W/python/python312._pth"
copy_package "$W/app"

crlf() { sed 's/$/\r/' > "$1"; }
crlf "$W/bypass.cmd" <<'EOF'
@"%~dp0python\python.exe" -m bypassd %*
EOF
crlf "$W/Install.cmd" <<'EOF'
@echo off
rem Installs bypass for this Windows user (no administrator rights needed).
"%~dp0python\python.exe" -m bypassd install
echo.
pause
EOF
crlf "$W/Open Bypass.cmd" <<'EOF'
@start "" "%~dp0python\pythonw.exe" -m bypassd.gui
EOF
python3 -I "$REPO/release/windows/make_icon.py" "$W/bypass.ico"
crlf "$W/README.txt" <<EOF
bypass $VER for Windows (portable)
==================================

The easiest way to get Bypass is the installer, Bypass-Setup-$VER.exe: it adds Bypass to
the Start menu and to Settings > Apps. This zip is the portable version:

  Open Bypass.cmd   opens the Bypass app from this folder, without installing anything.
  Install.cmd       installs it for this Windows user (no admin rights): Start menu, and the
                    bypass command for terminals.

The bypass command (open a NEW terminal after Install.cmd):

  bypass roblox          Roblox (exit Roblox first)
  bypass steam           Steam  (Steam menu > Exit first)
  bypass chrome          or msedge, brave, helium, firefox (close the browser first)
  bypass on              everything that follows the Windows proxy setting, until Ctrl-C
  bypass off             undo the proxy setting if a bypass window was killed
  bypass doctor          check the setup
  bypass uninstall       remove bypass (your settings are kept)

The Start menu also gets a "bypass" folder with shortcuts.

If Windows SmartScreen warns about Install.cmd: More info > Run anyway.
(python\python.exe is the official Python from python.org, signed by the
Python Software Foundation.)
EOF
rm -f "$OUT/bypass-windows.zip"
(cd "$WORK/win" && python3 -I -c "
import os, sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'w', zipfile.ZIP_DEFLATED) as z:
    for root, _, files in os.walk('bypass'):
        for f in sorted(files):
            p = os.path.join(root, f)
            z.write(p, p)
" "$OUT/bypass-windows.zip")

ls -l "$OUT/bypass-linux.pyz" "$OUT/bypass-windows.zip"
