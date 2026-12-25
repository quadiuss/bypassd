#!/usr/bin/env bash
# The sdist (bypassd-VER.tar.gz) is the full source release, install.sh included.
# Builds a clean, shareable release into dist/ from an explicit allowlist.
# Nothing outside the allowlist (old experiments, keys, browser profiles, logs) is ever included.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VER="$(sed -n 's/^version = "\(.*\)"/\1/p' "$REPO/pyproject.toml")"
NAME="bypassd-$VER"
OUT="$REPO/dist"
STAGE="$OUT/stage/$NAME"

rm -rf "$OUT"
mkdir -p "$STAGE"
cd "$REPO"

ALLOW=(
  bypassd/*.py bypassd/gui/*.py bypassd/gui/static
  bypassd/defaults.json
  bypassd/README.md bypassd/COVERAGE.md
  etc/bypassd.json install.sh USAGE.md LICENSE pyproject.toml MANIFEST.in
  tests/test_units.py tests/test_cli.py tests/test_integration.py tests/test_windows.py
  tests/test_gui.py tests/test_pkt.py tests/test_relay.py tests/test_hops.py
  tests/test_race.py tests/test_exclusions.py tests/test_diagnose.py tests/fake_dpi.py
  tests/fake_socks5.py tests/ipv6_echo.py tests/clients
)
for f in "${ALLOW[@]}"; do
  mkdir -p "$STAGE/$(dirname "$f")"
  cp -r "$f" "$STAGE/$f"
done
cp README.md "$STAGE/README.md"
mkdir -p "$STAGE/docs" && cp docs/*.md "$STAGE/docs/"
mkdir -p "$STAGE/release/windows" && cp release/PKGBUILD "$STAGE/release/PKGBUILD"
cp release/windows/install.ps1 release/windows/bypass.iss release/windows/build-installer.ps1 \
   release/windows/make_icon.py "$STAGE/release/windows/"
find "$STAGE" -depth -name '__pycache__' -exec rm -rf {} +

# Safety net: refuse to ship secrets or personal paths.
if find "$STAGE" \( -name '*.key' -o -name '*.pem' -o -name '*.db' -o -name '*.sqlite*' -o -name '*.log' \) | grep -q .; then
  echo "refusing: secret-looking files in the stage" >&2; exit 1
fi
if grep -rIl -e "$HOME" -e "$(id -un)" "$STAGE" | grep -q .; then
  echo "refusing: personal paths or user name found in:" >&2
  grep -rIl -e "$HOME" -e "$(id -un)" "$STAGE" >&2; exit 1
fi

if command -v uv >/dev/null; then
  (cd "$STAGE" && uv build --out-dir "$OUT" -q)
else
  (cd "$STAGE" && python3 -m build --outdir "$OUT")
fi
rm -rf "$OUT/stage"
# Drop the builder's user and group names from the sdist (owner shows as root:root).
python3 - "$OUT/$NAME.tar.gz" <<'PY'
import gzip, io, sys, tarfile
p = sys.argv[1]
src = tarfile.open(p)
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as dst:
    for m in src.getmembers():
        m.uid = m.gid = 0
        m.uname = m.gname = "root"
        dst.addfile(m, src.extractfile(m) if m.isfile() else None)
with gzip.GzipFile(p, "wb", mtime=0) as fh:
    fh.write(buf.getvalue())
PY
cp release/windows/install.ps1 "$OUT/install-windows.ps1"
"$REPO/release/build-bundles.sh" >/dev/null
(cd "$OUT" && sha256sum -- * > SHA256SUMS)
ls -l "$OUT"
