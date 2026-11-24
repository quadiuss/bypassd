"""The link between a bypass run and the desktop app that started it.

The desktop app (bypassd.gui) starts every app session as an ordinary bypass command in its
own process, so a crash on either side never leaves the other in a half-done state, and the
command line keeps working exactly as before. Two files connect them, both named by
environment variables the app sets for the run:

  BYPASSD_SESSION_STATUS   the run writes its state here as JSON: pid, run folder, how the
                           program's traffic is brought to bypass, phase, exit code
  BYPASSD_SESSION_STOP     the app creates this file to ask the run to stop: the run then
                           asks its program to close and undoes everything it changed

Without these variables (a run from a terminal) every call here does nothing.
"""
import json
import os
import time


class Link:
    def __init__(self, status_path=None, stop_path=None):
        self.status_path, self.stop_path = status_path, stop_path
        self.data = {}

    @classmethod
    def from_env(cls):
        link = cls(os.environ.get("BYPASSD_SESSION_STATUS") or None,
                   os.environ.get("BYPASSD_SESSION_STOP") or None)
        if link.active and os.name == "posix":
            # The app stops a Linux run with SIGINT (cleanup as after Ctrl-C). A process
            # started in the background may inherit SIGINT as ignored: take it back.
            import signal
            try:
                signal.signal(signal.SIGINT, signal.default_int_handler)
            except ValueError:          # not the main thread
                pass
        return link

    @property
    def active(self):
        return bool(self.status_path)

    def update(self, **kw):
        if not self.status_path:
            return
        self.data.update(kw, updated=time.time())
        tmp = f"{self.status_path}.{os.getpid()}.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh)
            os.replace(tmp, self.status_path)
        except OSError:
            pass                        # the app shows what it can; never break the run

    def stop_requested(self):
        return bool(self.stop_path) and os.path.exists(self.stop_path)


def read_status(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}
