"""`bypass report`: one zip with what is needed to see why a program does not work.

Contents: the last runs' logs (proxy, hop report, direct connections, pasta), the doctor
output, learned verdicts, the blocked-site rules, the proxy settings (Windows), the system
facts that decide whether packet capture can work, and the apps' own logs. User names, home
paths, SteamIDs, e-mail addresses and anything that looks like a token or cookie are removed.
bypass never uploads the report; the user decides whom to send it to.
"""
import contextlib
import glob
import io
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
import zipfile

from . import wintcp

IS_WINDOWS = sys.platform == "win32"
RUNS = 3
TAIL = 2 * 1024 * 1024          # bytes kept from the end of each log

_SECRET_KEYS = (r"token|ticket|auth[\w-]*|session[\w-]*|cookie|password|passwd|secret|api_?key|"
                r"access_?key|signature|sig|\.ROBLOSECURITY|rbx-?\w*auth\w*")
REDACTIONS = [
    # Roblox join tickets: URL-encoded JSON with the account id, name and display name.
    (re.compile(r"ticket=\{[^\s]*"), "ticket=<redacted>"),
    (re.compile(r"(?i)(\"?(?:user_?id|user_?name|display_?name|alternate_?name)\"?(?:%3a|%3d|[:=])\s*"
                r"(?:%22|\")?)[^\"%&,}\s]+"), r"\1<redacted>"),
    (re.compile(r"eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]+"), "<token>"),                      # JWT
    (re.compile(r"(?i)(authorization:\s*(?:\w+\s+)?)\S+"), r"\1<redacted>"),
    (re.compile(r"(?i)((?:%s)[\"']?\s*[:=]\s*[\"']?)([^\s\"'&,;}]+)" % _SECRET_KEYS), r"\1<redacted>"),
    (re.compile(r"\b7656119\d{10}\b"), "<steamid>"),                                  # SteamID64
    (re.compile(r"\[U:1:\d+\]"), "[U:1:<id>]"),                                       # SteamID3
    (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"), "<email>"),
    (re.compile(r"\b[A-Za-z0-9+/_-]{48,}={0,2}"), "<long>"),
]


def personal_names():
    """Strings that identify the user: home folder and user names."""
    out = set()
    home = os.path.expanduser("~")
    if len(home) > 3:
        out.add(home)
        out.add(home.replace("\\", "/"))
        out.add(home.replace("\\", "\\\\"))
    for var in ("USERNAME", "USER", "LOGNAME"):
        v = os.environ.get(var)
        if v and len(v) >= 3:
            out.add(v)
    base = os.path.basename(home)
    if len(base) >= 3:
        out.add(base)
    return sorted(out, key=len, reverse=True)


def own_addresses():
    """This PC's own IP addresses (with a time stamp they identify a person on a managed network)."""
    out = set()
    for fam, probe in ((socket.AF_INET, "1.1.1.1"), (socket.AF_INET6, "2606:4700:4700::1111")):
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.connect((probe, 53))          # no packet is sent for a UDP connect
                out.add(s.getsockname()[0])
        except OSError:
            pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            out.add(info[4][0])
    except OSError:
        pass
    return {a.split("%")[0] for a in out
            if a and not a.startswith(("127.", "::1", "0.", "fe80")) and a != "::"}


def redact(text, names=None):
    for pat, rep in REDACTIONS:
        text = pat.sub(rep, text)
    for n in names if names is not None else personal_names():
        if re.fullmatch(r"[\d.]+|[0-9a-fA-F:]+:[0-9a-fA-F:]*", n):     # an address of this PC
            text = re.sub(r"(?<![\w.:])" + re.escape(n) + r"(?![\w.])", "<this-pc>", text)
        else:
            text = re.sub(re.escape(n), "<user>", text, flags=re.IGNORECASE)
    return text


def tail(path, limit=TAIL):
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - limit))
            data = fh.read()
    except OSError:
        return None
    text = data.decode("utf-8", errors="replace")
    if size > limit:
        text = f"[... first {size - limit} bytes left out ...]\n" + text.split("\n", 1)[-1]
    return text


def recent_runs(sd, n=RUNS):
    runs = os.path.join(sd, "runs")
    try:
        dirs = [os.path.join(runs, d) for d in os.listdir(runs)]
    except OSError:
        return []
    dirs = [d for d in dirs if os.path.isdir(d)]
    return sorted(dirs, key=os.path.getmtime)[-n:]


def _newest(pattern, n):
    hits = [f for f in glob.glob(os.path.expandvars(os.path.expanduser(pattern))) if os.path.isfile(f)]
    return sorted(hits, key=os.path.getmtime)[-n:]


def app_log_files():
    """(name in the zip, path) of the apps' own logs that exist on this PC."""
    if IS_WINDOWS:
        from .winlaunch import find_steam
        steam = find_steam()
        sets = []
        if steam:
            d = os.path.join(os.path.dirname(steam), "logs")
            sets += [("steam", os.path.join(d, f), 1) for f in
                     ("connection_log.txt", "content_log.txt", "bootstrap_log.txt", "webhelper.txt")]
        sets += [("roblox", r"%LOCALAPPDATA%\Roblox\logs\*Player*.log", 3),
                 ("roblox", r"%LOCALAPPDATA%\Roblox\logs\*Installer*.log", 1),
                 ("bloxstrap", r"%LOCALAPPDATA%\Bloxstrap\Logs\*.log", 3),
                 ("fishstrap", r"%LOCALAPPDATA%\Fishstrap\Logs\*.log", 3),
                 ("ubisoft", r"%ProgramFiles(x86)%\Ubisoft\Ubisoft Game Launcher\logs\launcher_log.txt", 1),
                 ("ubisoft", r"%LOCALAPPDATA%\Ubisoft Game Launcher\logs\*.txt", 3)]
    else:
        sets = [("steam", "~/.local/share/Steam/logs/connection_log.txt", 1),
                ("steam", "~/.local/share/Steam/logs/content_log.txt", 1),
                ("steam", "~/.var/app/com.valvesoftware.Steam/.local/share/Steam/logs/connection_log.txt", 1),
                ("sober", "~/.var/app/org.vinegarhq.Sober/data/sober/appData/logs/*.log", 3)]
    out = []
    for name, pattern, n in sets:
        for f in _newest(pattern, n):
            out.append((f"apps/{name}/{os.path.basename(f)}", f))
    return out


def _run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout,
                           creationflags=0x08000000 if IS_WINDOWS else 0)
        enc = "oem" if IS_WINDOWS else "utf-8"     # console tools write the OEM code page
        return (r.stdout + r.stderr).decode(enc, errors="replace").strip()
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        return f"({type(e).__name__}: {e})"


def _safe(fn):
    try:
        return fn()
    except Exception as e:             # noqa: BLE001 - one missing fact must not drop the rest
        return f"({type(e).__name__}: {e})"


def windows_facts(sd):
    """Proxy settings, Windows build, antivirus and Memory Integrity (driver loading)."""
    from . import winlaunch
    facts = {"platform": _safe(platform.platform), "machine": platform.machine(),
             "python": sys.version.split()[0]}
    try:
        facts["internet_settings"] = winlaunch.WinReg().read()
    except OSError as e:
        facts["internet_settings"] = str(e)
    try:
        with open(os.path.join(sd, "system-proxy-backup.json")) as fh:
            facts["proxy_backup_left_over"] = json.load(fh)
    except (OSError, ValueError):
        facts["proxy_backup_left_over"] = None
    facts["proxy_env"] = {k: v for k, v in os.environ.items() if "proxy" in k.lower()}
    facts["winhttp_proxy"] = _run(["netsh", "winhttp", "show", "proxy"])
    facts["antivirus"] = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                               "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName "
                               "AntiVirusProduct | ForEach-Object { $_.displayName + ' ' + "
                               "$_.productState }"], timeout=60)
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\DeviceGuard"
                            r"\Scenarios\HypervisorEnforcedCodeIntegrity") as k:
            facts["memory_integrity"] = winreg.QueryValueEx(k, "Enabled")[0]
    except OSError:
        facts["memory_integrity"] = "not set (off)"
    facts["autostart"] = _safe(lambda: winlaunch.autostart_status(sd))
    facts["roblox_store_package"] = _safe(winlaunch.store_roblox_family)

    def relay():
        from . import winrelay
        return {"status": winrelay.status(sd), "data": winrelay._load(sd)}
    facts["relay"] = _safe(relay)
    return facts


def linux_facts():
    return {"platform": platform.platform(), "machine": platform.machine(),
            "python": sys.version.split()[0],
            "pasta": _run(["pasta", "--version"]).splitlines()[:1],
            "proxy_env": {k: v for k, v in os.environ.items() if "proxy" in k.lower()}}


def summarize_runs(runs):
    """Short human summary: per run, the app, methods used, failures, direct connections."""
    lines = []
    for d in runs:
        name = os.path.basename(d)
        text = tail(os.path.join(d, "proxy.log")) or ""
        counts = {}
        for m in re.findall(r"[\w\]]:\d+ -> ([a-z]{3,}(?: http)?)\b(?! now uses)", text):
            counts[m] = counts.get(m, 0) + 1
        failed = len(re.findall(r"(?i)\bfailed\b", text))
        how = ", ".join(f"{v} {k}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1])) or "no connections"
        lines.append(f"run {name}: {how}; {failed} failed attempt(s) in the proxy log")
        conns = wintcp.summarize(os.path.join(d, "connections.txt"))
        if conns:
            top = ", ".join(f"{k} ({v})" for k, v in sorted(conns.items(), key=lambda kv: -kv[1]))
            lines.append(f"  went around the proxy (direct to :443/:80): {top}")
        hops = tail(os.path.join(d, "hops.txt"))
        if hops:
            lines.append("  " + hops.strip().splitlines()[0])
    return lines


def build(sd, cfg_path, doctor=None, out_dir=None, names=None):
    """Write the report zip; returns (path, summary lines)."""
    names = (personal_names() + sorted(own_addresses())) if names is None else names
    out_dir = out_dir or os.path.join(sd, "reports")
    os.makedirs(out_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = os.path.join(out_dir, f"bypass-report-{stamp}.zip")
    runs = recent_runs(sd)
    summary = summarize_runs(runs)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        def put(arc, text):
            if text is not None:
                z.writestr(f"bypass-report/{arc}", redact(text, names))

        put("summary.txt", "\n".join(summary) + "\n")
        for d in runs:
            base = os.path.basename(d)
            for f in sorted(os.listdir(d)):
                full = os.path.join(d, f)
                if os.path.isfile(full) and f.endswith((".log", ".txt", ".json")):
                    put(f"runs/{base}/{f}", tail(full))
        if doctor is not None:
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                    doctor()
            except (Exception, SystemExit) as e:   # noqa: BLE001 - a report must still be written
                buf.write(f"\n(doctor stopped: {type(e).__name__}: {e})\n")
            put("doctor.txt", buf.getvalue())
        put("verdicts.json", tail(os.path.join(sd, "verdicts.json")))
        try:
            with open(cfg_path) as fh:
                cfg = json.load(fh)
            put("config.json", json.dumps({k: cfg.get(k) for k in ("rules", "apps") if k in cfg}, indent=1))
        except (OSError, ValueError):
            put("config.json", "(no config file)")
        try:
            facts = windows_facts(sd) if IS_WINDOWS else linux_facts()
        except Exception as e:               # noqa: BLE001
            facts = {"error": f"{type(e).__name__}: {e}"}
        put("system.json", json.dumps(facts, indent=1, default=str))
        for arc, f in app_log_files():
            put(arc, tail(f))
    return path, summary
