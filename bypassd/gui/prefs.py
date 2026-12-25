"""The desktop app's own preferences (gui.json next to bypass's config.json)."""
import json
import os

DEFAULTS = {
    "theme": "system",            # system | light | dark
    "developer": False,           # developer mode: per-app sessions, logs, diagnosis
    "remember_recent": True,
    "tor": False,                 # Tor fallback for new sessions
    "first_run_done": False,
    "store_note_done": False,     # the note about Microsoft Store apps was dismissed
    "recent": [],                 # [{"name", "path", "args", "app_id"}], newest first
    "system_ok": [],              # app keys the user agreed may use the Windows proxy setting
}
MAX_RECENT = 12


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
            if k in ("remember_recent", "tor", "first_run_done", "developer", "store_note_done") and not isinstance(v, bool):
                raise ValueError(k)
            self.data[k] = v
        if not self.data["remember_recent"]:
            # Forget apps remembered automatically; keep the ones the user added on purpose.
            self.data["recent"] = [e for e in self.data["recent"] if e.get("added")]
        self.save()

    def add_recent(self, entry, force=False):
        """Remember an app the user started (or added: force, even if remembering is off)."""
        if not self.data["remember_recent"] and not force:
            return
        if force:
            entry = {**entry, "added": True}
        same = lambda e: e.get("path") == entry.get("path") and e.get("args") == entry.get("args")  # noqa: E731
        old = next((e for e in self.data["recent"] if same(e)), None)
        if old and old.get("added"):
            entry = {**entry, "added": True, "name": old.get("name") or entry.get("name")}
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
