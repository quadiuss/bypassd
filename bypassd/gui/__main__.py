"""Start the Bypass desktop app:   pythonw -m bypassd.gui   (the Start-menu shortcut)

    --background    no window: turn Bypass on, with its icon by the clock (at sign-in)
    --no-window     serve only and print the address (tests, or to open it yourself)
    --quit          ask a running Bypass app to stop its sessions and close (installer)
One app runs per user: starting it again opens another window of the running one.
"""
import json
import os
import sys
import time
import traceback
import urllib.request

IS_WINDOWS = sys.platform == "win32"


def _paths():
    from .. import cli
    sd = cli.state_dir()
    cfg_path = cli.default_config(None)
    return sd, cfg_path, os.path.join(os.path.dirname(cfg_path), "gui.json")


def _instance_file(sd):
    return os.path.join(sd, "gui-instance.json")


def _call(inst, action, body=None, timeout=5):
    req = urllib.request.Request(
        f"http://127.0.0.1:{inst['port']}/api/{action}",
        data=json.dumps(body or {}).encode() if body is not None else None,
        headers={"X-Bypass-Token": inst["token"], "Content-Type": "application/json"})
    # Never through a proxy: the Windows proxy setting may point at bypass itself.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as r:
        return json.load(r)


def running_instance(sd):
    try:
        with open(_instance_file(sd), encoding="utf-8") as fh:
            inst = json.load(fh)
        _call(inst, "ping")
        return inst
    except (OSError, ValueError, KeyError):
        return None


def _fatal(text):
    if IS_WINDOWS:
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, text, "Bypass", 0x10)
            return
        except (AttributeError, OSError):
            pass
    print(text, file=sys.stderr)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    sd, cfg_path, prefs_path = _paths()
    os.makedirs(sd, exist_ok=True)
    inst = running_instance(sd)
    if "--quit" in argv:
        if not inst:
            return 0
        try:
            _call(inst, "quit", {"stop_sessions": True})
        except OSError:
            return 1
        from ..winlaunch import pid_alive
        for _ in range(150):
            if not pid_alive(inst.get("pid", 0)):
                return 0
            time.sleep(1)
        return 1
    if inst:
        if "--background" in argv:
            return 0                    # already here
        if IS_WINDOWS:
            try:                        # let the running app come to the front
                import ctypes
                ctypes.windll.user32.AllowSetForegroundWindow(-1)
            except (AttributeError, OSError):
                pass
        _call(inst, "show", {}, timeout=20)
        return 0

    from . import desktop
    from .server import App, serve
    extra = [a for a in os.environ.get("BYPASSD_GUI_FLAGS", "").split() if a in ("--host-net", "-v")]
    app = App(sd, cfg_path, prefs_path, extra_flags=extra)
    httpd, port, token = serve(app)
    import threading
    if not IS_WINDOWS:
        import signal
        signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=app.shutdown, daemon=True).start())
    tmp = _instance_file(sd) + ".tmp"
    # Readable by this user only: it holds the API token.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"pid": os.getpid(), "port": port, "token": token}, fh)
    os.replace(tmp, _instance_file(sd))
    try:
        if "--no-window" in argv:
            if sys.stdout:
                print(app.url, flush=True)
        else:
            if IS_WINDOWS and desktop.signin_get():
                desktop.signin_set(True)        # the command may be from an older version
            tray = app.start_tray()
            if "--background" in argv and tray:
                app.do_power({"on": True})
            else:
                app.open_or_focus()
        app.quit_event.wait()
    except KeyboardInterrupt:
        app.shutdown(stop_sessions=True)
    finally:
        httpd.shutdown()
        try:
            with open(_instance_file(sd), encoding="utf-8") as fh:
                mine = json.load(fh).get("pid") == os.getpid()
            if mine:                        # after closing it: Windows can't delete an open file
                os.unlink(_instance_file(sd))
        except (OSError, ValueError):
            pass
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException:                       # noqa: BLE001 - no console under pythonw
        detail = traceback.format_exc()
        try:
            from .. import cli
            with open(os.path.join(cli.state_dir(), "gui-error.log"), "a", encoding="utf-8") as fh:
                fh.write(time.strftime("%Y-%m-%d %H:%M:%S ") + detail + "\n")
        except Exception:                       # noqa: BLE001
            pass
        _fatal("Bypass stopped because of an error.\n\n" + detail.strip().splitlines()[-1])
        sys.exit(1)
