"""The desktop app's own preferences (gui.json next to bypass's config.json)."""
import json
import os

DEFAULTS = {
    "theme": "system",            # system | light | dark
    "remember_recent": True,
    "tor": False,                 # Tor fallback for new sessions
    "first_run_done": False,
    "recent": [],                 # [{"name", "path", "args", "app_id"}], newest first
    "system_ok": [],              # app keys the user agreed may use the Windows proxy setting
}
MAX_RECENT = 6


class Prefs:
    def __init__(self, path):
        self.path = path
        self.data = dict(DEFAULTS)
        try:
            with open(path, encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                self.data.update({k: v for k, v in loaded.items() if k in DEFAULTS})
        except (OSError, ValueError):
            pass

    def __getitem__(self, key):
        return self.data[key]

    def save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, indent=2)
        os.replace(tmp, self.path)

    def set(self, **kw):
        for k, v in kw.items():
            if k not in DEFAULTS:
                raise KeyError(k)
            if k == "theme" and v not in ("system", "light", "dark"):
                raise ValueError("theme")
            if k in ("remember_recent", "tor", "first_run_done") and not isinstance(v, bool):
                raise ValueError(k)
            self.data[k] = v
        if not self.data["remember_recent"]:
            self.data["recent"] = []
        self.save()

    def add_recent(self, entry):
        if not self.data["remember_recent"]:
            return
        same = lambda e: e.get("path") == entry.get("path") and e.get("args") == entry.get("args")  # noqa: E731
        self.data["recent"] = ([entry] + [e for e in self.data["recent"] if not same(e)])[:MAX_RECENT]
        self.save()

    def remove_recent(self, path, args):
        self.data["recent"] = [e for e in self.data["recent"]
                               if not (e.get("path") == path and e.get("args") == args)]
        self.save()

    def allow_system(self, key):
        if key and key not in self.data["system_ok"]:
            self.data["system_ok"].append(key)
            self.save()
