"""Diagnostics for the desktop app: the same facts as `bypass doctor`, as structured items in
plain words, each with what to do about it. And the connection test, which runs real
connections through Bypass's own engine (not a ping)."""
import copy
import io
import os
import re
import shutil
import socket
import ssl
import sys
import threading
import time

from .. import proxy as proxymod
from .. import winlaunch
from ..policy import DEFAULTS, load_config

IS_WINDOWS = sys.platform == "win32"


def item(cid, title, state, text, fix=None, fix_label=None, details=None):
    return {"id": cid, "title": title, "state": state, "text": text, "fix": fix,
            "fix_label": fix_label, "details": details}


def install_location():
    """Where this copy runs from: (kind, folder)."""
    from ..winsetup import dest_dir
    here = os.path.dirname(os.path.dirname(os.path.abspath(sys.executable)))
    if IS_WINDOWS and os.path.normcase(here) == os.path.normcase(dest_dir()):
        return "installed", here
    if os.environ.get("BYPASSD_BUNDLE") or os.path.isfile(os.path.join(here, "bypass.cmd")):
        return "portable", here
    return "source", os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def leftover_proxy(sd, reg=None):
    """True if a run that no longer exists left the Windows proxy setting changed."""
    if not IS_WINDOWS and reg is None:
        return False
    sp = winlaunch.SystemProxy(sd, reg)
    return os.path.exists(sp.backup) and not sp.holder()


def restore_proxy(sd, reg=None):
    """'restored', 'nothing', or 'busy' (a live session holds the setting)."""
    if not IS_WINDOWS and reg is None:
        return "nothing"                # there is no Windows proxy setting
    sp = winlaunch.SystemProxy(sd, reg)
    if sp.holder():
        return "busy"
    if not os.path.exists(sp.backup):
        return "nothing"
    sp.recover()
    return "restored"


def run_checks(sd, cfg_path, version, reg=None):
    out = []
    kind, folder = install_location()
    ok_py = sys.version_info >= (3, 10)
    out.append(item("install", "Bypass is installed", "ok" if ok_py else "error",
                    {"installed": f"Version {version}, installed for this Windows user.",
                     "portable": f"Version {version}, running from the portable folder.",
                     "source": f"Version {version}, running from its source folder."}[kind]
                    if ok_py else "This copy of Bypass uses a Python that is too old. Reinstall Bypass.",
                    details=folder))
    out.append(_service_check(sd))
    if IS_WINDOWS or reg is not None:
        if leftover_proxy(sd, reg):
            out.append(item("proxy", "Windows proxy setting", "error",
                            "An earlier session ended without putting your Windows proxy setting back. "
                            "Some apps may be offline until it is restored.",
                            fix="restore_proxy", fix_label="Restore Windows proxy settings"))
        else:
            out.append(item("proxy", "Windows proxy setting", "ok",
                            "Nothing left over: the setting is as you (or Windows) set it."))
        try:
            if (reg or winlaunch.WinReg()).per_machine_policy():
                out.append(item("policy", "Organisation policy", "warn",
                                "A policy on this PC makes proxy settings apply to the whole machine, so "
                                "Steam, Roblox and Firefox may not be able to use Bypass. Browsers like "
                                "Chrome and Edge still work."))
        except OSError:
            pass
    if IS_WINDOWS:
        out += _windows_apps(sd, cfg_path)
    else:
        out += _linux_tools()
    tor = shutil.which("tor") or (IS_WINDOWS and winlaunch._first_existing(
        r"%ProgramFiles%\Tor\tor.exe", r"%LOCALAPPDATA%\Tor\tor.exe",
        r"%USERPROFILE%\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe"))
    out.append(item("tor", "Tor (optional)", "ok" if tor else "info",
                    "Installed: Tor fallback can be used." if tor else
                    "Not installed. Only needed for the optional Tor fallback.",
                    fix=None if tor else "link_tor", fix_label=None if tor else "Get Tor",
                    details=tor or None))
    return out


def tor_available():
    return bool(shutil.which("tor") or (IS_WINDOWS and winlaunch._first_existing(
        r"%ProgramFiles%\Tor\tor.exe", r"%LOCALAPPDATA%\Tor\tor.exe",
        r"%USERPROFILE%\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe")))


def _windows_apps(sd, cfg_path):
    out = []
    fam = winlaunch.store_roblox_family()
    if fam:
        out.append(item("store_roblox", "Roblox from the Microsoft Store", "warn",
                        "Store apps aren't allowed to connect to programs on this PC, so this Roblox "
                        "can't use Bypass. Install Roblox from roblox.com instead (recommended).",
                        details=f"Or, as administrator: CheckNetIsolation LoopbackExempt -a -n={fam}"))
    from .. import winrelay
    sites = winrelay.relay_domains(load_config(cfg_path))
    if sites:
        st = winrelay.status(sd, domains=sites)
        out.append(item("relay", "Local relay", "ok" if st == "ok" else "warn",
                        "The relay certificate is trusted for: " + ", ".join(sites) if st == "ok" else
                        "Relay sites are set, but Windows doesn't trust the relay certificate, so "
                        "they won't work.", fix=None if st == "ok" else "relay_repair",
                        fix_label=None if st == "ok" else "Set up the relay again"))
    if winlaunch.autostart_status() == "twice":
        out.append(item("autostart", "Steam at sign-in", "warn",
                        "Steam added its own sign-in entry back, so it also starts without Bypass.",
                        fix="steam_autostart", fix_label="Fix it"))
    return out


def _linux_tools():
    out = []
    missing = [t for t in ("pasta", "nft", "openssl") if not shutil.which(t)]
    out.append(item("tools", "Required tools", "error" if missing else "ok",
                    "Missing: " + ", ".join(missing) + ". Install them with your package manager."
                    if missing else "pasta, nftables and openssl are installed."))
    return out


def _service_check(sd):
    """Bypass's local proxy starts and answers (no internet needed)."""
    from ..frontproxy import FrontProxy
    eff = copy.deepcopy(DEFAULTS)
    eff.update(prewarm_enabled=False, decoy_names=[], relay=False)
    px = None
    try:
        os.makedirs(sd, exist_ok=True)
        px = FrontProxy(eff, sd)
        port = px.start()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"\x05\x01\x00")
            ok = s.recv(2) == b"\x05\x00"
    except Exception as e:              # noqa: BLE001 - reported, not raised
        return item("service", "Local connection service", "error",
                    "Bypass's local connection service couldn't start. Security software may be "
                    "blocking it.", details=f"{type(e).__name__}: {e}")
    finally:
        if px is not None:
            try:
                px.stop()
            except Exception:           # noqa: BLE001
                pass
    if not ok:
        return item("service", "Local connection service", "error",
                    "Bypass's local connection service started but didn't answer correctly.")
    return item("service", "Local connection service", "ok", "Starts and answers on this PC.")


# ---------------------------------------------------------------------------- connection test

TEST_SITES = [("store.steampowered.com", "Steam"), ("www.roblox.com", "Roblox"),
              ("example.com", "An ordinary website")]


class _Capture(io.StringIO):
    def __init__(self):
        super().__init__()
        self.lock = threading.Lock()

    def write(self, s):
        with self.lock:
            return super().write(s)


def connection_test(cfg_path, sd, sites=TEST_SITES, timeout=25):
    """Fetch each site over HTTPS through a temporary Bypass proxy, verifying the real
    certificate. Returns [{host, label, ok, method, text}]."""
    from ..frontproxy import FrontProxy
    eff = {**copy.deepcopy(DEFAULTS), **copy.deepcopy(load_config(cfg_path))}
    eff.update(prewarm_enabled=False, decoy_names=[], relay=False)
    cap = _Capture()
    proxymod.set_log_stream(cap)
    px = FrontProxy(eff, sd)
    port = px.start()
    results = [None] * len(sites)

    def one(i, host, label):
        t0 = time.time()
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
            s.settimeout(timeout)
            s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = s.recv(1024)
                if not chunk:
                    break
                head += chunk
            if b" 200" not in head.split(b"\r\n", 1)[0]:
                raise OSError("the proxy could not reach the site")
            t = ssl.create_default_context().wrap_socket(s, server_hostname=host)
            t.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: bypass-test\r\n"
                      "Connection: close\r\n\r\n".encode())
            status = t.recv(64).split(b"\r\n", 1)[0].decode(errors="replace")
            t.close()
            if not status.startswith("HTTP/"):
                raise OSError("no answer")
            results[i] = {"host": host, "label": label, "ok": True, "secs": round(time.time() - t0, 1)}
        except ssl.SSLCertVerificationError:
            results[i] = {"host": host, "label": label, "ok": False,
                          "text": "The network answered with a fake certificate (it intercepts this site)."}
        except (OSError, ssl.SSLError) as e:
            results[i] = {"host": host, "label": label, "ok": False,
                          "text": "Couldn't connect.", "details": f"{type(e).__name__}: {e}"}

    threads = [threading.Thread(target=one, args=(i, h, label), daemon=True)
               for i, (h, label) in enumerate(sites)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout + 10)
    px.stop()
    proxymod.set_log_stream(None)
    log = cap.getvalue()
    for r in results:
        if r is None:
            continue
        m = re.search(re.escape(r["host"]) + r":443 -> (passthrough|split|decoy|tunnel)", log)
        method = {"passthrough": "direct", "split": "alternative", "decoy": "relay",
                  "tunnel": "tor"}.get(m.group(1)) if m else None
        r["method"] = method
        if r["ok"]:
            r["text"] = {"direct": "Works directly.",
                         "alternative": "Works through Bypass's alternative route.",
                         "relay": "Works through the local relay.",
                         "tor": "Works through Tor."}.get(method, "Works.")
    return [r for r in results if r], [ln for ln in log.splitlines() if ln.strip()][-40:]
