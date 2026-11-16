"""Install or remove the one-file Linux bundle (bypass-linux.pyz) for the current user.

    python3 bypass-linux.pyz install     copy itself to ~/.local/bin/bypass, check the setup,
                                         add launcher entries for Sober and Steam if present
    bypass uninstall                     remove the command and its launcher entries
                                         (settings in ~/.config/bypassd are kept)

No root, no network, no package index: the .pyz file is the whole program.
"""
import argparse
import os
import shutil
import stat
import sys
import zipfile

BIN = os.path.expanduser("~/.local/bin/bypass")
APPS = os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "applications")


def running_bundle():
    """Path of the .pyz this code runs from, or None when running from a source checkout."""
    path = os.environ.get("BYPASSD_BUNDLE") or os.path.abspath(sys.argv[0])
    return path if os.path.isfile(path) and zipfile.is_zipfile(path) else None


def install(bundle):
    from . import cli
    os.makedirs(os.path.dirname(BIN), exist_ok=True)
    if os.path.abspath(bundle) != os.path.abspath(BIN):
        tmp = BIN + ".new"
        shutil.copyfile(bundle, tmp)
        os.chmod(tmp, 0o755)
        os.replace(tmp, BIN)          # atomic: a running bypass keeps its old copy open
    else:
        os.chmod(BIN, os.stat(BIN).st_mode | stat.S_IXUSR)
    print(f"Installed {BIN}")
    rc = cli.cmd_doctor(argparse.Namespace(config=None))
    if shutil.which("flatpak"):
        import subprocess
        if subprocess.run(["flatpak", "info", "org.vinegarhq.Sober"], capture_output=True).returncode == 0:
            cli.cmd_desktop(argparse.Namespace(name="sober", config=None))
    if shutil.which("steam"):
        cli.cmd_desktop(argparse.Namespace(name="steam", config=None))
    if os.path.dirname(BIN) not in os.environ.get("PATH", "").split(os.pathsep):
        print(f"\nNote: {os.path.dirname(BIN)} is not on your PATH yet.\n"
              "  bash/zsh: add  export PATH=\"$HOME/.local/bin:$PATH\"  to ~/.bashrc or ~/.zshrc\n"
              "  fish:     fish_add_path ~/.local/bin")
    print("\nTry:  bypass help" if rc == 0 else "\nFix the items above, then: bypass doctor")
    return 0


def uninstall():
    removed = []
    for path in [BIN] + [os.path.join(APPS, f) for f in (os.listdir(APPS) if os.path.isdir(APPS) else [])
                         if f.startswith("bypass-") and f.endswith(".desktop")]:
        try:
            os.unlink(path)
            removed.append(path)
        except OSError:
            pass
    for p in removed:
        print(f"Removed {p}")
    print("Settings (~/.config/bypassd) and logs (~/.local/state/bypassd) were kept.")
    return 0


def main(argv):
    cmd = argv[0] if argv else ""
    if cmd == "install":
        bundle = running_bundle()
        if not bundle:
            sys.exit("bypass: `install` is for the one-file bundle (python3 bypass-linux.pyz install).\n"
                     "        From a source folder, run ./install.sh instead.")
        return install(bundle)
    if cmd == "uninstall":
        return uninstall()
    sys.exit(f"unknown command {cmd}")
