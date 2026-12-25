"""bypass: run any program so that SNI-filtered sites work, without a system-wide VPN.

Everyday use (see `bypass help`):

  bypass sober                      launch a saved app
  bypass curl https://example.com   run any command through the bypass
  bypass --tor firefox              same, with a private Tor exit for hard hosts
  bypass check store.steampowered.com
  bypass block example.com | unblock example.com | hosts
  bypass apps | add-app NAME CMD... | desktop NAME
  bypass trust-browser firefox|chromium | untrust-browser ...
  bypass doctor

Advanced/raw (used by the tests): bypass run [--config F] [--pre CMD] [--ready COND] -- CMD...
"""
import argparse
import configparser
import copy
import json
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

from . import hostdial, winlaunch
from .ca import build_bundle, init_ca
from .policy import Policy, load_config

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SYSTEM_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
PROXY_PORT = 8898
TOR_PORT = 9050

# ---------------------------------------------------------------------------- paths


IS_WINDOWS = sys.platform == "win32"


def state_dir():
    if IS_WINDOWS:
        return winlaunch.state_dir()
    return os.environ.get("BYPASSD_STATE") or os.path.join(
        os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state"), "bypassd")


def user_config_path():
    if IS_WINDOWS:
        return winlaunch.config_path()
    return os.environ.get("BYPASSD_CONFIG") or os.path.join(
        os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "bypassd", "config.json")


DEFAULT_APPS = {
    "sober": {
        "description": "Roblox via Sober (Flatpak)",
        "cmd": ["flatpak", "run", "org.vinegarhq.Sober"],
        "tor": False,
        "icon": "org.vinegarhq.Sober",
        "rules": [],
    },
    "steam": {
        "description": "Steam client",
        "cmd": ["steam"],
        "tor": False,
        "icon": "steam",
        "rules": [],
    },
}


def default_config(path):
    """Config to use: explicit path > $BYPASSD_CONFIG > user config (created on first use)."""
    if path:
        return path
    return ensure_config(user_config_path())


def ensure_config(p):
    """Create the config at `p` with the defaults if it does not exist yet; add the exclusion
    list to one from an older version."""
    if not os.path.exists(p):
        os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
        base = load_defaults()
        base.setdefault("apps", winlaunch.default_apps() if IS_WINDOWS else copy.deepcopy(DEFAULT_APPS))
        save_config(p, base)
        return p
    try:
        cfg = raw_config(p)
        if isinstance(cfg, dict) and "exclude" not in cfg:
            cfg["exclude"] = load_defaults().get("exclude") or {"sites": [], "apps": []}
            save_config(p, cfg)
    except (OSError, ValueError):
        pass                            # reported where it is read
    return p


def load_defaults():
    """Built-in defaults. Read through importlib so it also works from a one-file .pyz bundle."""
    try:
        from importlib.resources import files
        return json.loads(files("bypassd").joinpath("defaults.json").read_text())
    except (OSError, ModuleNotFoundError, FileNotFoundError):
        with open(defaults_path()) as fh:
            return json.load(fh)


def defaults_path():
    """Built-in defaults: shipped inside the package (repo checkouts also have etc/bypassd.json)."""
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "defaults.json")
    return here if os.path.exists(here) else os.path.join(ROOT, "etc", "bypassd.json")


def save_config(path, cfg):
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(cfg, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def raw_config(path):
    with open(path) as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------- CA


def all_rule_domains(cfg):
    doms = {r["suffix"].lstrip(".").lower() for r in cfg.get("rules", [])}
    for app in (cfg.get("apps") or {}).values():
        doms |= {r["suffix"].lstrip(".").lower() for r in app.get("rules", [])}
    return sorted(doms)


def ensure_ca(cfg, sd, quiet=False):
    """Create the CA, or recreate it when the rules now cover domains it was not constrained to."""
    domains = all_rule_domains(cfg)
    if not domains:
        sys.exit("bypass: no blocked hosts configured. Add one with: bypass block example.com")
    ca_dir = os.path.join(sd, "ca")
    marker = os.path.join(ca_dir, "domains.json")
    have = None
    try:
        with open(marker) as fh:
            have = set(json.load(fh))
    except (OSError, ValueError):
        pass
    if os.path.exists(os.path.join(ca_dir, "ca.crt")) and (have is None or not set(domains) <= have):
        shutil.rmtree(ca_dir, ignore_errors=True)
        shutil.rmtree(os.path.join(sd, "leaves"), ignore_errors=True)
        if not quiet:
            print("bypass: blocked-host list changed, so the local certificate authority was renewed.\n"
                  "        If you trusted it in a browser, run `bypass trust-browser ...` again.",
                  file=sys.stderr)
    crt, key = init_ca(ca_dir, domains)
    with open(marker, "w") as fh:
        json.dump(domains, fh)
    bundle = build_bundle(SYSTEM_BUNDLE, crt, os.path.join(sd, "bundle.pem"))
    return crt, key, bundle


def build_java_truststore(crt, sd):
    """Copy the JDK's cacerts and add the bypass CA. Returns the path, or None if no JDK."""
    java = shutil.which("java")
    if not java or not shutil.which("keytool"):
        return None
    home = os.path.dirname(os.path.dirname(os.path.realpath(java)))
    src = os.path.join(home, "lib", "security", "cacerts")
    if not os.path.exists(src):
        return None
    dst = os.path.join(sd, "java", "cacerts")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    tmp = f"{dst}.{os.getpid()}.tmp"
    shutil.copyfile(src, tmp)
    subprocess.run(["keytool", "-delete", "-alias", "bypassd-ca", "-keystore", tmp,
                    "-storepass", "changeit"], capture_output=True)
    subprocess.run(["keytool", "-importcert", "-noprompt", "-alias", "bypassd-ca", "-file", crt,
                    "-keystore", tmp, "-storepass", "changeit"], check=True, capture_output=True)
    os.replace(tmp, dst)
    return dst


# ---------------------------------------------------------------------------- run machinery

RUN_SH = r"""#!/bin/bash
# Generated by bypass. Runs inside: pasta --config-net -- bash run.sh CMD...
set -u
readlink /proc/self/ns/net > {nsfile}
# Background jobs (proxy, Tor) ignore SIGINT in a non-interactive shell: stop them explicitly.
cleanup() {{ kill $(jobs -p) 2>/dev/null; }}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
nft add table inet bypassd 2>/dev/null
nft add chain inet bypassd out '{{ type nat hook output priority -100; }}' 2>/dev/null
nft add rule inet bypassd out meta mark 1 accept 2>/dev/null
# Names a DNS filter blocks resolve to 0.0.0.0 / ::1: leave those alone so the app gets an
# instant "connection refused" instead of a proxy connection that can only fail.
nft add rule inet bypassd out ip daddr '{{ 0.0.0.0/8, 127.0.0.0/8 }}' accept 2>/dev/null
nft add rule inet bypassd out ip6 daddr '{{ ::, ::1 }}' accept 2>/dev/null
nft add rule inet bypassd out tcp dport 443 redirect to :{port} 2>/dev/null
# Fail closed: without the redirect the program's traffic would go out unproxied.
if ! nft list chain inet bypassd out 2>/dev/null | grep -q "redirect to :{port}"; then
  echo "bypass: could not redirect traffic in the private network (nft failed); the program was NOT run." >&2
  nft add table inet bypassd_probe 2>&1 | head -3 >&2
  echo "        Is the nf_tables kernel module available? Try: sudo modprobe nf_tables" >&2
  exit 3
fi
{udp_block}
{pre}
BYPASSD_HOSTDIAL={hostdial} PYTHONPATH={root} {python} -m bypassd.proxy --config {config} --state {state} --port {port} {proxy_log} &
for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null && break; sleep 0.05; done
# Fail closed: a program must never run unproxied because its proxy did not start.
if ! (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null; then
  echo "bypass: the local proxy did not start; the program was NOT run. See the log below." >&2
  cat {proxy_log_file} >&2 2>/dev/null
  exit 3
fi
{system_trust}
{trust_env}
{ready}
# Drop back to your own user: the namespace's root is needed only for nft and mounts above,
# and many apps (Firefox, Chromium, Steam) refuse to run as root.
if ! unshare --user --map-user={uid} --map-group={gid} -- true 2>/dev/null; then
  echo "bypass: cannot switch back to your own user inside the private network; the program was NOT run." >&2
  echo {userns_hint} >&2
  exit 3
fi
unshare --user --map-user={uid} --map-group={gid} -- "$@"
rc=$?
# grace period: the proxy must finish flushing verdicts before the namespace is torn down
sleep 1
exit $rc
"""

# System CA locations used by GnuTLS, NSS-less Linux apps, Go, and others.
# Bind-mounted inside the namespace only (mount ns owned by our userns): the host is untouched.
SYSTEM_CA_PATHS = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
    "/etc/ca-certificates/extracted/ca-bundle.trust.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
]


def system_trust_block(bundle):
    paths = " ".join(SYSTEM_CA_PATHS)
    return f'for p in {paths}; do [ -e "$p" ] && mount --bind {shlex.quote(bundle)} "$p" 2>/dev/null; done'


def flatpak_app_id(cmd):
    """App ID of a `flatpak run ...` command, or None."""
    if not cmd or os.path.basename(cmd[0]) != "flatpak" or "run" not in cmd:
        return None
    for tok in cmd[cmd.index("run") + 1:]:
        if not tok.startswith("-"):
            return tok
    return None


def trust_env_exports(bundle, ca):
    return ("export SSL_CERT_FILE={b} CURL_CA_BUNDLE={b} REQUESTS_CA_BUNDLE={b}\n"
            "export GIT_SSL_CAINFO={b} NODE_EXTRA_CA_CERTS={c} PIP_CERT={b}").format(
                b=shlex.quote(bundle), c=shlex.quote(ca))


TOR_CACHE_FILES = ("cached-certs", "cached-microdesc-consensus", "cached-microdescs",
                   "cached-microdescs.new")


def tor_pre_ready(run_dir, sd):
    """Shell snippets that start a private, client-only Tor for this run and wait for it.

    Each run gets its own Tor data directory (two Tors cannot share one). It is seeded from a
    shared cache so a warm start takes seconds; the cache is refreshed when the run ends.
    """
    tdir = os.path.join(run_dir, "tor")
    data = os.path.join(tdir, "data")
    os.makedirs(data, mode=0o700, exist_ok=True)
    os.chmod(data, 0o700)
    cache = os.path.join(sd, "tor-cache")
    first = True
    for f in TOR_CACHE_FILES:
        src = os.path.join(cache, f)
        if os.path.exists(src):
            shutil.copyfile(src, os.path.join(data, f))
            first = False
    log = os.path.join(tdir, "tor.log")
    torrc = os.path.join(tdir, "torrc")
    with open(torrc, "w") as fh:
        fh.write(f"SocksPort 127.0.0.1:{TOR_PORT}\nClientOnly 1\nLog notice file {log}\n")
    q = shlex.quote
    pre = f"tor -f {q(torrc)} --DataDirectory {q(data)} >/dev/null 2>&1"
    hint = " (first run can take a minute)" if first else ""
    ready = (
        f"echo 'bypass: connecting the Tor exit{hint}...' >&2\n"
        f"for i in $(seq 240); do grep -q 'Bootstrapped 100%' {q(log)} 2>/dev/null && break; "
        f"if [ $((i % 10)) = 0 ]; then p=$(grep -o 'Bootstrapped [0-9]*%' {q(log)} 2>/dev/null | tail -1); "
        f"echo \"bypass:   tor ${{p:-starting}}\" >&2; fi; sleep 1; done\n"
        f"if grep -q 'Bootstrapped 100%' {q(log)} 2>/dev/null; then echo 'bypass: Tor exit ready.' >&2; "
        f"else echo 'bypass: Tor did not finish connecting; blocked sites may fail.' >&2; fi"
    )
    return pre, ready


def save_tor_cache(run_dir, sd):
    data = os.path.join(run_dir, "tor", "data")
    cache = os.path.join(sd, "tor-cache")
    os.makedirs(cache, mode=0o700, exist_ok=True)
    for f in TOR_CACHE_FILES:
        src = os.path.join(data, f)
        if os.path.exists(src):
            tmp = os.path.join(cache, f".{f}.{os.getpid()}")
            shutil.copyfile(src, tmp)
            os.replace(tmp, os.path.join(cache, f))


def new_run_dir(sd, keep=5):
    """A private directory per run, so simultaneous runs never share Tor, logs or settings."""
    runs = os.path.join(sd, "runs")
    os.makedirs(runs, exist_ok=True)
    old = sorted((d for d in os.listdir(runs) if not os.path.exists(os.path.join(runs, d, ".active"))),
                 key=lambda d: os.path.getmtime(os.path.join(runs, d)))
    for d in old[:-keep] if len(old) > keep else []:
        shutil.rmtree(os.path.join(runs, d), ignore_errors=True)
    d = tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S-"), dir=runs)
    open(os.path.join(d, ".active"), "w").close()
    return d


def atomic_copy(src, dst):
    tmp = f"{dst}.{os.getpid()}.tmp"
    shutil.copyfile(src, tmp)
    os.replace(tmp, dst)


DESYNC_ARGS = ["--ip", "127.0.0.1", "--port", "1080", "--disorder", "1", "--split", "1",
               "--auto=torst", "--tlsrec", "1+s"]
DESYNC_PORT = 1080


def find_desync_binary(cfg):
    """An external ciadpi/byedpi, used only when enabled ("desync": true) or a command is given.
    The built-in split strategies (proxy) cover the same cases without a separate process."""
    if cfg.get("desync_command"):
        return cfg["desync_command"]
    if not cfg.get("desync"):
        return None
    for name in ("ciadpi", "byedpi"):
        p = shutil.which(name)
        if p:
            return [p]
    for p in (os.path.expanduser("~/.local/share/byedpi-gtk/ciadpi"),):
        if os.path.exists(p):
            return [p]
    return None


def desync_plan(cfg):
    """A local DPI-desync SOCKS5 proxy for this run, or None."""
    binary = find_desync_binary(cfg)
    if not binary:
        return None
    args = cfg.get("desync_args") or DESYNC_ARGS
    q = shlex.quote
    pre = " ".join(q(x) for x in binary + args) + " >/dev/null 2>&1"
    ready = (f"for _ in $(seq 40); do (exec 3<>/dev/tcp/127.0.0.1/{DESYNC_PORT}) 2>/dev/null && break; "
             "sleep 0.25; done")
    return {"pre": pre, "ready": ready, "endpoint": f"127.0.0.1:{DESYNC_PORT}"}


def free_port():
    """A port free on this machine right now (each run gets its own, so runs never collide)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


PKG_NAMES = {   # tool package -> per-family package name where it differs
    "nss": {"debian": "libnss3-tools", "fedora": "nss-tools", "suse": "mozilla-nss-tools"},
    "libnotify": {"debian": "libnotify-bin"},
}


def distro_family():
    ids = ""
    try:
        with open("/etc/os-release") as fh:
            for line in fh:
                if line.startswith(("ID=", "ID_LIKE=")):
                    ids += " " + line.split("=", 1)[1].strip().strip('"').lower()
    except OSError:
        pass
    for fam, keys in (("arch", ("arch", "cachyos", "manjaro", "endeavouros")),
                      ("debian", ("debian", "ubuntu", "mint", "pop")),
                      ("fedora", ("fedora", "rhel", "centos", "nobara", "bazzite")),
                      ("suse", ("suse", "opensuse"))):
        if any(k in ids for k in keys):
            return fam
    return ""


def install_hint(pkg):
    fam = distro_family()
    name = PKG_NAMES.get(pkg, {}).get(fam, pkg)
    return {"arch": f"sudo pacman -S {name}", "debian": f"sudo apt install {name}",
            "fedora": f"sudo dnf install {name}", "suse": f"sudo zypper install {name}"
            }.get(fam, f"install the package that provides it ({name})")


def _read(path):
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return None


def userns_hint():
    """Why unprivileged user namespaces might not work here, and what to do about it."""
    if _read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == "1":
        return ("        Your system (Ubuntu 24.04 or later?) restricts user namespaces through AppArmor.\n"
                "        Allow them:  sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0\n"
                "        (to keep it after reboot, put that setting in /etc/sysctl.d/60-bypass.conf)")
    if _read("/proc/sys/kernel/unprivileged_userns_clone") == "0":
        return "        Enable user namespaces:  sudo sysctl kernel.unprivileged_userns_clone=1"
    if _read("/proc/sys/user/max_user_namespaces") == "0":
        return "        Enable user namespaces:  sudo sysctl user.max_user_namespaces=15000"
    status = _read("/proc/self/status") or ""
    if "NoNewPrivs:\t1" in status:
        return ("        bypass was started from a sandboxed program (no-new-privileges is set).\n"
                "        Run it from a normal terminal instead.")
    return "        Check that unprivileged user namespaces are enabled on this system."


def require_tools():
    missing = []
    for tool, pkg in (("pasta", "passt"), ("nft", "nftables"), ("openssl", "openssl"),
                      ("unshare", "util-linux")):
        if not shutil.which(tool):
            missing.append(f"{tool} (install: {install_hint(pkg)})")
    if missing:
        sys.exit("bypass: missing required tools:\n  " + "\n  ".join(missing))
    if os.geteuid() == 0 and not os.environ.get("BYPASSD_ALLOW_ROOT"):
        sys.exit("bypass: don't run bypass with sudo or as root; run it as your normal user.\n"
                 "        (It needs no root, and programs started as root use root's settings.)")


def launch(cmd, cfg, cfg_path, *, pre=(), ready=None, verbose=True, log_path=None, debug_net=False):
    """Run cmd in a rootless namespace whose HTTPS goes through the proxy. Returns the exit code."""
    require_tools()
    sd = state_dir()
    os.makedirs(sd, exist_ok=True)
    crt, _key, bundle = ensure_ca(cfg, sd, quiet=False)
    udp_mode = cfg.get("block_udp443")
    verdict = "drop" if udp_mode == "drop" else "reject"
    udp = ("nft add chain inet bypassd filt '{ type filter hook output priority 0; }' 2>/dev/null\n"
           f"nft add rule inet bypassd filt udp dport 443 {verdict} 2>/dev/null"
           if udp_mode else "# udp443 not blocked")
    st = system_trust_block(bundle) if cfg.get("system_trust", True) else "# system_trust disabled"
    cmd = list(cmd)
    app = flatpak_app_id(cmd)
    if app:
        # Flatpak sandboxes cannot read host state dirs. Put the bundle in the app's own
        # config dir (visible inside the sandbox) and pass the variables with --env.
        appdir = os.path.join(os.path.expanduser("~/.var/app"), app, "config", "bypassd")
        os.makedirs(appdir, exist_ok=True)
        sandbox_bundle = os.path.join(appdir, "ca-bundle.pem")
        atomic_copy(bundle, sandbox_bundle)
        i = cmd.index("run") + 1
        while i < len(cmd) and cmd[i].startswith("-"):
            i += 1
        cmd[i:i] = [f"--env={k}={sandbox_bundle}" for k in
                    ("SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "PIP_CERT")]
        trust_env = "# flatpak: trust passed via --env into the sandbox"
    else:
        trust_env = trust_env_exports(bundle, crt)
        jks = build_java_truststore(crt, sd)
        if jks:
            trust_env += (f"\nexport JAVA_TOOL_OPTIONS='-Djavax.net.ssl.trustStore={jks} "
                          "-Djavax.net.ssl.trustStorePassword=changeit'")
    proxy_log = "" if verbose or not log_path else f"2>>{shlex.quote(log_path)}"
    port = free_port()
    fd_ns, nsfile = tempfile.mkstemp(prefix="bypassd-ns-", dir=sd)
    os.close(fd_ns)
    # Host-side dialer for split connections (see hostdial.py): private dir, removed at exit.
    # Unix socket paths are limited to 108 bytes: use the short per-user runtime folder, not the
    # state folder (whose path can be long), or the host-side dialer would silently not start.
    rt = os.environ.get("XDG_RUNTIME_DIR")
    dial_dir = tempfile.mkdtemp(prefix="bypassd-", dir=rt if rt and os.path.isdir(rt) else None)
    dial_sock = os.path.join(dial_dir, "s")
    try:
        dial_srv = hostdial.serve(dial_sock)
    except OSError as e:
        dial_srv, dial_sock = None, ""
        print(f"bypass: note: the host-side dialer did not start ({e}); splits will be slower.",
              file=sys.stderr)
    script = RUN_SH.format(userns_hint=shlex.quote(userns_hint()), port=port, root=shlex.quote(ROOT), hostdial=shlex.quote(dial_sock), python=shlex.quote(sys.executable), config=shlex.quote(cfg_path),
                           proxy_log_file=shlex.quote(log_path or "/dev/null"),
                           state=shlex.quote(sd), system_trust=st, udp_block=udp,
                           trust_env=trust_env, proxy_log=proxy_log, nsfile=shlex.quote(nsfile),
                           uid=os.getuid(), gid=os.getgid(),
                           pre="\n".join(f"( {p} ) &" for p in pre),
                           ready=ready or "# no readiness gate")
    fd, path = tempfile.mkstemp(prefix="bypassd-run-", suffix=".sh", dir=sd)
    with os.fdopen(fd, "w") as fh:
        fh.write(script)
    os.chmod(path, stat.S_IRWXU)
    stop = {"sig": None}

    def on_signal(signum, _frame):
        stop["sig"] = signum

    old_handlers = {sg: signal.signal(sg, on_signal) for sg in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    inner = ["bash", path, *cmd]
    pasta_err = None
    if debug_net and log_path:
        # In debug mode pasta also prints every log line on its stderr, which the program
        # inherits. pasta's lines are in pasta.log already, so pasta's stderr goes nowhere and the
        # program reopens the terminal itself. (pasta closes extra fds, so the terminal is passed
        # by name.) Not on a terminal (desktop launcher): leave stderr as it is.
        try:
            tty = os.ttyname(2)
        except OSError:
            tty = None
        if tty:
            inner = ["bash", "-c", 'exec 2>"$0"; exec "$@"', tty, *inner]
            pasta_err = subprocess.DEVNULL
    proc = subprocess.Popen(["pasta", *pasta_log_args(log_path, debug_net), "--config-net",
                             "--", *inner], stderr=pasta_err)
    try:
        while proc.poll() is None:
            if stop["sig"] is not None:
                _stop_namespace(nsfile, grace=8)
                break
            time.sleep(0.2)
        try:
            rc = proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.wait()
    finally:
        _stop_namespace(nsfile, grace=3)   # nothing from this run may outlive it
        for sg, h in old_handlers.items():
            signal.signal(sg, h)
        if dial_srv is not None:
            dial_srv.close()
        shutil.rmtree(dial_dir, ignore_errors=True)
        for f in (path, nsfile):
            try:
                os.unlink(f)
            except OSError:
                pass
    return 130 if stop["sig"] == signal.SIGINT else (128 + stop["sig"] if stop["sig"] else rc)


def _namespace_pids(ns):
    pids = []
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                if os.readlink(f"/proc/{d}/ns/net") == ns:
                    pids.append(int(d))
            except OSError:
                pass
    return pids


def _stop_namespace(nsfile, grace):
    """SIGTERM every process in the run's private network namespace, then SIGKILL stragglers."""
    try:
        with open(nsfile) as fh:
            ns = fh.read().strip()
    except OSError:
        return
    if not ns or ns == os.readlink("/proc/self/ns/net"):
        return   # never touch the host namespace
    for pid in _namespace_pids(ns):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    deadline = time.time() + grace
    while time.time() < deadline and _namespace_pids(ns):
        time.sleep(0.2)
    for pid in _namespace_pids(ns):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def effective_config(cfg, app=None, tor=False):
    """Global config plus an app's own rules (app rules win for the same domain) plus the Tor exit."""
    eff = copy.deepcopy(cfg)
    if app:
        own = {r["suffix"].lstrip(".").lower() for r in app.get("rules", [])}
        eff["rules"] = list(app.get("rules", [])) + [
            r for r in cfg.get("rules", []) if r["suffix"].lstrip(".").lower() not in own]
    if tor:
        eff["tunnel_socks5"] = f"127.0.0.1:{TOR_PORT}"
    if "block_udp443" not in cfg:
        eff["block_udp443"] = "reject"   # QUIC would bypass the proxy; browsers fall back to TCP
    return eff


def pasta_log_args(log_path, debug_net=False):
    """pasta's own log in the run folder: warnings only (capped) by default; with --debug-net one
    line per network flow, so a lost game connection shows whether pasta dropped its packets."""
    if not log_path:
        return ["--quiet"]
    f = os.path.join(os.path.dirname(log_path), "pasta.log")
    if debug_net:
        return ["-d", "--log-file", f, "--log-size", str(32 << 20)]
    return ["--quiet", "--log-file", f, "--log-size", str(1 << 20)]


# Messages pasta 2026_10_02 prints when it fails to carry a flow's packets.
PASTA_DROP = re.compile(r"Couldn't open flow specific socket|Dropping datagram with no flow|"
                        r"Couldn't connect flow socket|Can't set up socket: .*drop|"
                        r"Failed to discard datagram|Error receiving datagrams|Flow table full|"
                        r"\S+ dropped\b")
PASTA_DEBUG = re.compile(r"Flow \d+ \((?:NEW|INI|TGT)\)")


def _game_joins(path):
    """[(joined_at, server, server_ips, lost_at)], hop count for one Roblox log."""
    joins, hops = [], 0
    with open(path, errors="replace") as fh:
        for ln in fh:
            t = ln[11:19]
            if "! Joining game" in ln:
                joins.append({"t": t, "server": None, "ips": set(), "lost": None})
                continue
            if "SessionTransitionFSM] Teleported." in ln:
                hops += 1
                continue
            m = (re.search(r"Connection accepted from (\S+)", ln)
                 or re.search(r"Connected to server at (\S+)", ln))
            if m:
                if not joins:             # log without "Joining game" lines
                    joins.append({"t": t, "server": None, "ips": set(), "lost": None})
                j = joins[-1]
                addr = m.group(1)
                j["ips"].add(re.split(r"[|]|:(?=\d+$)", addr)[0])
                if "accepted" in ln or not j["server"]:
                    j["server"] = addr
                continue
            if joins and joins[-1]["lost"] is None and ("AckTimeout" in ln or "ID_CONNECTION_LOST" in ln):
                joins[-1]["lost"] = t
    return joins, hops


def hop_report(run_dir):
    """Roblox game server joins and hops from the app logs copied into run_dir, and whether each
    held. Returns printable lines ([] when there is nothing to say); also saved as hops.txt."""
    import glob
    joins, hops = [], 0
    for f in sorted(glob.glob(os.path.join(run_dir, "app-*.log"))):
        try:
            j, h = _game_joins(f)
        except OSError:
            continue
        joins += j
        hops += h
    if not joins:
        return []
    lost = [j for j in joins if j["lost"]]
    out = [f"Roblox: joined {len(joins)} game server(s), {hops} server hop(s); "
           + (f"{len(lost)} connection(s) lost." if lost else "every connection held.")]
    pasta_log = os.path.join(run_dir, "pasta.log")
    lines, debug = [], False
    try:
        with open(pasta_log, errors="replace") as fh:
            lines = fh.read().splitlines()
        debug = any(PASTA_DEBUG.search(ln) for ln in lines)
    except OSError:
        pass
    for j in lost:
        out.append(f"  joined {j['server'] or 'a server'} at {j['t']} UTC, "
                   f"connection lost at {j['lost']} UTC")
        if not lines and not os.path.exists(pasta_log):
            continue                     # --host-net run: no pasta involved
        # pasta lines about this server: its address, or a flow number that carried it.
        flows = {m.group(1) for ln in lines if any(ip in ln for ip in j["ips"])
                 for m in [re.search(r"Flow (\d+) ", ln)] if m}
        drops = [ln for ln in lines if PASTA_DROP.search(ln) and (
            any(ip in ln for ip in j["ips"]) or any(f"Flow {n} " in ln for n in flows))]
        if drops:
            out.append(f"  pasta dropped this server's packets ({len(drops)} times; see {pasta_log}):"
                       " bypass's private network is at fault.")
        elif debug:
            out.append("  pasta logged no problem with this server: its packets most likely stopped"
                       " before reaching this PC (the network or Roblox).")
        else:
            out.append("  To see whether bypass's private network caused it, run once with:"
                       "  bypass --debug-net sober")
    try:
        with open(os.path.join(run_dir, "hops.txt"), "w") as fh:
            fh.write("\n".join(out) + "\n")
    except OSError:
        pass
    return out


def summarize(log_path, rc=0):
    """One-paragraph summary of what the proxy did, from its log."""
    try:
        with open(log_path) as fh:
            lines = fh.read().splitlines()
    except OSError:
        return
    modes, unreachable = {}, set()
    for ln in lines:
        m = re.search(r"\] (\S+):443 -> (passthrough|decoy|tunnel|unreachable)(?: via (desync|tor))?", ln)
        if m:
            host, mode, via = m.groups()
            if mode == "tunnel" and via:
                mode = f"tunnel ({via})"
            modes.setdefault(mode, set()).add(host)
            if mode == "unreachable":
                unreachable.add(host)
    handled = {k: len(v) for k, v in modes.items() if k not in ("passthrough", "unreachable")}
    tier_names = {"tunnel (desync)": "desync tunnel", "tunnel (tor)": "Tor tunnel", "tunnel": "tunnel"}
    handled = {tier_names.get(k, k): n for k, n in handled.items()}
    if handled:
        parts = ", ".join(f"{n} via {k}" for k, n in sorted(handled.items()))
        print(f"bypass: blocked hosts handled this run: {parts}.", file=sys.stderr)
    untrusted = sorted({m.group(1) for m in (re.search(r"\] (\S+):443 untrusted-cert", ln) for ln in lines) if m})
    if untrusted:
        print("bypass: the app rejected the bypass certificate for: " + ", ".join(untrusted[:5]),
              file=sys.stderr)
        print("        For a browser run once: bypass trust-browser firefox   (or chromium)",
              file=sys.stderr)
    if unreachable:
        print("bypass: could not reach: " + ", ".join(sorted(unreachable)[:6])
              + ("..." if len(unreachable) > 6 else ""), file=sys.stderr)
        print("        Try again with a tunnel:  bypass --tor ...", file=sys.stderr)
    if handled or unreachable or rc not in (0, 130):
        print(f"bypass: details in {log_path}", file=sys.stderr)


APP_LOGS = {
    # Roblox (Sober) keeps only its latest log; a copy per run lets a failed join or server hop
    # be matched against the proxy log afterwards.
    "org.vinegarhq.Sober": "~/.var/app/org.vinegarhq.Sober/data/sober/appData/logs/*.log",
}


def keep_app_logs(cmd, run_dir, since):
    import glob
    for marker, pattern in APP_LOGS.items():
        if marker in cmd:
            for f in glob.glob(os.path.expanduser(pattern)):
                m = re.search(r"_(\d{8}T\d{6})Z_", os.path.basename(f))
                if m:   # Sober names each log by its start time (UTC): only this run's
                    import calendar
                    st = calendar.timegm(time.strptime(m.group(1), "%Y%m%dT%H%M%S"))
                    if st < since - 5:
                        continue
                try:
                    if os.path.getmtime(f) >= since - 5:
                        shutil.copy2(f, os.path.join(run_dir, "app-" + os.path.basename(f)))
                except OSError:
                    pass


def notify(title, body):
    if not sys.stderr.isatty() and shutil.which("notify-send"):
        subprocess.run(["notify-send", "-a", "bypass", title, body], capture_output=True)


BROWSERS = {
    "firefox": "firefox", "firefox-esr": "firefox", "librewolf": "firefox", "floorp": "firefox",
    "zen-browser": "firefox", "chromium": "chromium", "google-chrome": "chromium",
    "google-chrome-stable": "chromium", "brave": "chromium", "brave-browser": "chromium",
    "helium-browser": "chromium", "helium": "chromium", "vivaldi": "chromium",
    "vivaldi-stable": "chromium", "thorium-browser": "chromium", "microsoft-edge": "chromium",
    "microsoft-edge-stable": "chromium", "opera": "chromium", "brave-browser-stable": "chromium",
    "ungoogled-chromium": "chromium", "cromite": "chromium",
}


def _running_outside(exe):
    """True if a process for this program already runs outside any bypass namespace."""
    me_ns = os.readlink("/proc/self/ns/net")
    names = {exe, exe + "-bin", exe.replace("-browser", ""), exe.split("-")[0]}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/cmdline", "rb") as fh:
                argv0 = fh.read().split(b"\0", 1)[0].decode(errors="replace")
            if os.path.basename(argv0) in names and os.readlink(f"/proc/{d}/ns/net") == me_ns:
                return True
        except OSError:
            pass
    return False


def _ca_trusted_in(family, crt):
    if not shutil.which("certutil"):
        return True
    try:
        targets = _nss_targets(family)
    except SystemExit:
        return False
    for prof in targets:
        r = subprocess.run(["certutil", "-L", "-d", f"sql:{prof}", "-n", "bypassd local CA"],
                           capture_output=True)
        if r.returncode != 0:
            return False
    return True


SINGLE_INSTANCE = {"steam": "Steam", "sober": "Sober"}


def browser_preflight(cmd, cfg):
    exe = os.path.basename(cmd[0])
    if exe in SINGLE_INSTANCE and _running_outside(exe):
        sys.exit(f"bypass: {SINGLE_INSTANCE[exe]} is already open outside bypass. Close it completely first;\n"
                 f"        otherwise the new window only reconnects to the running copy, which is not bypassed.")
    family = BROWSERS.get(exe)
    if not family:
        return
    if _running_outside(exe):
        sys.exit(f"bypass: {exe} is already open outside bypass. Close it completely first;\n"
                 f"        otherwise the new window opens in the running copy, which is not bypassed.")
    crt = os.path.join(state_dir(), "ca", "ca.crt")
    if os.path.exists(crt) and not _ca_trusted_in(family, crt):
        if sys.stdin.isatty():
            ans = input(f"bypass: {exe} does not trust the bypass certificate yet, so sites in your\n"
                        f"        list (e.g. Steam) would show a security warning. Trust it now? [Y/n] ")
            if ans.strip().lower() in ("", "y", "yes"):
                cmd_trust_browser(argparse.Namespace(browser=family, config=None))
        else:
            print(f"bypass: tip: run `bypass trust-browser {family}` once so listed sites load "
                  "without certificate warnings.", file=sys.stderr)


def friendly_run(cmd, cfg_path, *, app=None, tor=None, verbose=False, label=None, system=False,
                 host_net=False, debug_net=False, restart=False):
    if host_net and not IS_WINDOWS:
        # Test/compatibility mode: the program stays on the normal network (no namespace, no
        # pasta); its HTTPS reaches the proxy through proxy environment variables.
        use_tor = bool(tor) if tor is not None else bool(app and app.get("tor"))
        print("bypass: --host-net: only programs that honour HTTPS_PROXY are covered; "
              "everything else, including game traffic, uses the normal network.", file=sys.stderr)
        started, info = time.time(), {}
        rc = winlaunch.run(cmd, effective_config(load_config(cfg_path), app), tor=use_tor,
                           verbose=verbose, label=label, sd=state_dir(), host_net=True, info=info,
                           cfg_path=cfg_path)
        if info.get("run_dir"):
            keep_app_logs(cmd, info["run_dir"], started)
            for ln in hop_report(info["run_dir"]):
                print("bypass: " + ln, file=sys.stderr)
        return rc
    if IS_WINDOWS:
        use_tor = bool(tor) if tor is not None else bool(app and app.get("tor"))
        rc = winlaunch.run(cmd, effective_config(load_config(cfg_path), app), tor=use_tor,
                           verbose=verbose, label=label, force_system=system, restart=restart,
                           cfg_path=cfg_path)
        if rc not in (0, 130):
            print("bypass: to share what happened: bypass report", file=sys.stderr)
        return rc
    cfg = raw_config(cfg_path)
    if all_rule_domains(cfg):
        ensure_ca(cfg, state_dir(), quiet=True)
    exe_path = os.path.realpath(shutil.which(cmd[0]) or cmd[0])
    if exe_path.startswith("/snap/") or exe_path == "/usr/bin/snap":
        sys.exit(f"bypass: {os.path.basename(cmd[0])} is a Snap package. Snaps cannot start inside bypass's\n"
                 "        private network (their launcher needs real root). Install the .deb, Flatpak or\n"
                 "        tarball version of the program instead.")
    browser_preflight(cmd, cfg)
    if BROWSERS.get(os.path.basename(cmd[0])) == "chromium":
        # A proxy the browser is configured with (e.g. --proxy-server in a flags file, as for
        # ciadpi) would send its traffic around bypass, to an address that does not exist in
        # the private network. The last flag wins over earlier ones and over flags files.
        cmd = list(cmd) + ["--no-proxy-server"]
    use_tor = bool(tor) if tor is not None else bool(app and app.get("tor"))
    if use_tor and not shutil.which("tor"):
        sys.exit(f"bypass: --tor needs Tor installed (install: {install_hint('tor')})")
    eff = effective_config(cfg, app, use_tor)
    sd = state_dir()
    os.makedirs(sd, exist_ok=True)
    run_dir = new_run_dir(sd)
    desync = desync_plan(cfg)
    if desync:
        eff["desync_socks5"] = desync["endpoint"]
    eff_path = os.path.join(run_dir, "config.json")
    save_config(eff_path, eff)
    log_path = os.path.join(run_dir, "proxy.log")
    open(log_path, "w").close()
    link = os.path.join(sd, "last-run.log")
    tmp_link = f"{link}.{os.getpid()}"
    os.symlink(log_path, tmp_link)
    os.replace(tmp_link, link)
    pre, ready_parts = [], []
    if desync:
        pre.append(desync["pre"])
        ready_parts.append(desync["ready"])
    if use_tor:
        tor_cmd, tor_ready = tor_pre_ready(run_dir, sd)
        pre.append(tor_cmd)
        ready_parts.append(tor_ready)
    ready = "\n".join(ready_parts) or None
    name = label or os.path.basename(cmd[0])
    extras = [x for x, on in (("desync", bool(desync)), ("Tor", use_tor)) if on]
    print(f"bypass: starting {name}" + (f" (with {' + '.join(extras)})" if extras else ""), file=sys.stderr)
    started = time.time()
    from .sessionlink import Link
    link = Link.from_env()          # started from the desktop app: report the run folder
    link.update(pid=os.getpid(), run_dir=run_dir, phase="running", mode="namespace")
    rc = 1
    try:
        rc = launch(cmd, eff, eff_path, pre=pre, ready=ready, verbose=verbose, log_path=log_path,
                    debug_net=debug_net)
    finally:
        link.update(phase="done", rc=rc)
        if use_tor:
            save_tor_cache(run_dir, sd)
        try:
            os.unlink(os.path.join(run_dir, ".active"))
        except OSError:
            pass
    keep_app_logs(cmd, run_dir, started)
    for ln in hop_report(run_dir):
        print("bypass: " + ln, file=sys.stderr)
    if not verbose:
        summarize(log_path, rc)
    if rc not in (0, 130):
        notify(f"bypass: {name} exited with code {rc}", f"Log: {log_path}")
    return rc


# ---------------------------------------------------------------------------- commands

HELP = """\
bypass - run programs so that blocked sites work, without a system-wide VPN

Everyday:
  bypass app                         open the Bypass desktop app (needs Chromium/Chrome)
  bypass sober                       launch a saved app (see: bypass apps)
  bypass <command> [args...]         run any command through the bypass
                                     e.g. bypass curl https://store.steampowered.com
  bypass <command> --tor             also start a private Tor exit: any site the
                                     network blocks is then sent through it
                                     (e.g. bypass firefox --tor)

Blocked sites:
  bypass diagnose <site>             find out how this network treats a site, step by step
  bypass check <host>...             show whether a site is blocked and what will be used
  bypass exclude [<site>] [--remove] sites (on Windows also programs) that skip bypass
  bypass hosts                       list the sites the bypass handles
  bypass block <domain> [--tunnel|--split]  add a site (and its subdomains);
                                     --split always splits, --tunnel always uses Tor
  bypass unblock <domain>            remove a site

Apps:
  bypass apps                        list saved apps
  bypass add-app <name> [--tor] -- <command...>
  bypass remove-app <name>
  bypass desktop <name>              add "<name> (bypass)" to your app launcher

Browsers (Firefox and Chromium keep their own certificate store):
  bypass trust-browser firefox|chromium|<nss-dir>
  bypass untrust-browser firefox|chromium|<nss-dir>

Other:
  bypass doctor                      check that everything needed is installed
  bypass report                      zip the recent logs and settings (personal data removed)
                                     to share with whoever helps you
  bypass uninstall                   remove bypass (settings are kept)
  bypass help                        this text

Options (put them before the command):  -v/--verbose  show the proxy log live
                                        --host-net  no private network: the program's HTTPS
                                          goes to bypass via HTTPS_PROXY (test/compat mode)
                                        --debug-net  log every network flow of the private
                                          network (to diagnose lost game connections)
                                        --tor / --no-tor   override an app's Tor setting
Files: config {cfg}
       state  {state}
"""


HELP_WINDOWS = """\
bypass - run programs so that blocked sites work, without a VPN (Windows)

Everyday:
  bypass app                         open the Bypass app (the same as Start menu > Bypass)
  bypass roblox                      Roblox (through Bloxstrap if you have it)
  bypass steam                       Steam
  bypass --restart steam             Steam is already open: close it cleanly, reopen it here
  bypass autostart steam             Steam starts through bypass when you sign in
                                     (undo: bypass autostart --off)
  bypass chrome / msedge / firefox   a browser (close it first)
  bypass <program.exe> [args...]     any program
  bypass on                          turn the bypass on for every program that follows the
                                     Windows proxy setting, until you press Ctrl-C
  bypass off                         undo the proxy setting if a run was killed
  add --tor to any of these          also use a private Tor exit for sites nothing else reaches

Blocked sites:
  bypass diagnose <site>             find out how this network treats a site, step by step
  bypass check <host>...             show whether a site is blocked and what will be used
  bypass exclude [<site>] [--remove] sites (on Windows also programs) that skip bypass
  bypass hosts | block <domain> | unblock <domain>
  bypass block <domain> --relay      for a site the network intercepts (e.g. Ubisoft:
                                     dmx.upc.ubisoft.com): bypass relays it through a
                                     certificate only this PC trusts, only for that site
  bypass relay [--off]               list the relay sites / remove them and the certificate

Apps:
  bypass apps | add-app <name> -- <program...> | remove-app <name>

Other:
  bypass doctor                      check the setup
  bypass report                      zip the recent logs and settings (personal data removed)
                                     to share with whoever helps you
  bypass uninstall                   remove bypass (settings are kept)
  Options before the program:  -v (log live)  --tor  --system (use the Windows proxy setting)
                               --restart (close the program's open copy first; Steam)
Files: config {cfg}
       state  {state}
"""


def cmd_help(_args=None):
    print((HELP_WINDOWS if IS_WINDOWS else HELP).format(cfg=user_config_path(), state=state_dir()))
    return 0


def cmd_init(args):
    crt, _key, bundle = ensure_ca(raw_config(default_config(args.config)), state_dir())
    print(f"CA:     {crt}\nbundle: {bundle}")
    return 0


def describe(d):
    if d.mode == "passthrough" and "no rule" in d.reason:
        return "not handled (not in your blocked list), connects normally"
    if d.mode == "passthrough":
        return "reachable directly, no bypass needed"
    if d.mode == "decoy":
        return f"blocked -> works via local decoy (edge {d.ip})"
    if d.mode == "tunnel":
        return "blocked -> uses the tunnel (start with --tor)"
    return "blocked, and the local trick cannot reach it -> needs a tunnel: bypass --tor ..."


def cmd_check(args):
    cfg_path = default_config(args.config)
    cfg = load_config(cfg_path)
    if getattr(args, "tor", False):
        cfg["tunnel_socks5"] = f"127.0.0.1:{TOR_PORT}"
    pol = Policy(cfg, os.path.join(state_dir(), "verdicts.json"))
    for host in args.hosts:
        host = re.sub(r"^https?://", "", host).split("/")[0]
        try:
            ip = socket.gethostbyname(host)
        except OSError as e:
            print(f"{host:34} DNS lookup failed ({e})")
            continue
        d = pol.decide(host, ip, 443)
        print(f"{host:34} {describe(d)}" if not args.raw else
              f"{host:34} {d.mode:12} {d.ip or ''} {d.decoy or ''} ({d.reason})")
    return 0


def cmd_hosts(args):
    cfg = raw_config(default_config(args.config))
    rules = cfg.get("rules", [])
    if not rules:
        print("No blocked sites configured. Add one with: bypass block example.com")
    for r in rules:
        print(f"  {r['suffix']:28} {r.get('mode', 'auto')}")
    for name, app in (cfg.get("apps") or {}).items():
        for r in app.get("rules", []):
            print(f"  {r['suffix']:28} {r.get('mode', 'auto'):9} (only for app '{name}')")
    return 0


def _norm_domain(d):
    d = re.sub(r"^https?://", "", d.strip().lower()).split("/")[0].lstrip("*.").rstrip(".")
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", d):
        sys.exit(f"bypass: '{d}' does not look like a domain (example: store.steampowered.com)")
    return d


def cmd_block(args):
    path = default_config(args.config)
    cfg = raw_config(path)
    before = _relay_sites(cfg)
    d = _norm_domain(args.domain)
    mode = ("tunnel" if args.tunnel else "decoy" if args.decoy
            else "split" if getattr(args, "split", False) else "auto")
    cfg["rules"] = [r for r in cfg.get("rules", []) if r["suffix"] != d] + [{"suffix": d, "mode": mode}]
    save_config(path, cfg)
    print(f"Added {d} (and its subdomains), mode {'relay' if mode == 'decoy' else mode}.")
    if mode == "tunnel":
        print("Tunnel mode needs an exit: launch with `bypass --tor ...`.")
    if IS_WINDOWS and _relay_sites(cfg) != before:
        return _sync_relay(cfg)
    return 0


def _relay_sites(cfg):
    from . import winrelay
    return winrelay.relay_domains(cfg)


def _sync_relay(cfg):
    """Windows: the relay CA follows the relay sites (created, replaced or removed)."""
    from . import winrelay
    st = winrelay.ensure(state_dir(), winrelay.relay_domains(cfg))
    return 0 if st in ("ok", "off") else 1


def cmd_unblock(args):
    path = default_config(args.config)
    cfg = raw_config(path)
    relay_before = _relay_sites(cfg)
    d = _norm_domain(args.domain)
    before = len(cfg.get("rules", []))
    cfg["rules"] = [r for r in cfg.get("rules", []) if r["suffix"] != d]
    save_config(path, cfg)
    print(f"Removed {d}." if len(cfg["rules"]) < before else f"{d} was not in the list.")
    if IS_WINDOWS and _relay_sites(cfg) != relay_before:
        return _sync_relay(cfg)
    return 0


def cmd_relay(args):
    """bypass relay: list the relay sites; --off removes them all and the certificate."""
    path = default_config(args.config)
    cfg = raw_config(path)
    if args.off:
        cfg["rules"] = [r for r in cfg.get("rules", []) if r.get("mode") != "decoy"]
        save_config(path, cfg)
        if IS_WINDOWS:
            from . import winrelay
            if winrelay.off(state_dir()) != 0:
                return 1
        print("bypass: no relay sites any more.")
        return 0
    from . import winrelay
    sites = winrelay.relay_domains(cfg)
    if not sites:
        print("No relay sites. Add one with: bypass block <site> --relay")
        return 0
    print("Relay sites (bypass ends the app's TLS here and connects to the real server itself):")
    for x in sites:
        print(f"  {x}")
    if IS_WINDOWS:
        st = winrelay.status(state_dir(), domains=sites)
        print("Certificate: " + {"ok": "trusted by Windows for this user",
                                 "not trusted": "NOT trusted; run: bypass relay --repair",
                                 "stale": "made for other sites; run: bypass relay --repair",
                                 "off": "not created yet; run: bypass relay --repair"}[st])
        if args.repair and st != "ok":
            return _sync_relay(cfg)
    return 0


def cmd_apps(args):
    cfg = raw_config(default_config(args.config))
    apps = cfg.get("apps") or {}
    if not apps:
        print("No saved apps. Add one with: bypass add-app NAME -- COMMAND...")
    for name, app in apps.items():
        exe = app["cmd"][0]
        ok = shutil.which(exe) and (exe != "flatpak" or _flatpak_installed(flatpak_app_id(app["cmd"])))
        flags = " [tor]" if app.get("tor") else ""
        print(f"  {name:12} {app.get('description', ' '.join(app['cmd'])):36}{flags}"
              + ("" if ok else "  (not installed)"))
    return 0


def _flatpak_installed(app_id):
    if not app_id:
        return False
    return subprocess.run(["flatpak", "info", app_id], capture_output=True).returncode == 0


def cmd_add_app(args):
    # Accept options on either side of the name: everything before "--" that starts with "-"
    # is an option, everything after "--" is the command.
    rest = list(args.cmd)
    if "--" in rest:
        opts, rest = rest[:rest.index("--")], rest[rest.index("--") + 1:]
    else:
        opts = []
        while rest and rest[0].startswith("--"):
            opts.append(rest.pop(0))
    for o in opts:
        if o == "--tor":
            args.tor = True
        else:
            sys.exit(f"bypass: unknown add-app option {o}")
    args.cmd = rest
    if not args.cmd:
        sys.exit("usage: bypass add-app NAME [--tor] -- COMMAND [ARGS...]")
    path = default_config(args.config)
    cfg = raw_config(path)
    name = args.name.lower()
    if name in SUBCOMMANDS:
        sys.exit(f"bypass: '{name}' is a bypass command; pick another app name")
    cfg.setdefault("apps", {})[name] = {"description": " ".join(args.cmd), "cmd": args.cmd,
                                        "tor": args.tor, "rules": []}
    save_config(path, cfg)
    print(f"Saved. Launch it with: bypass {name}")
    return 0


def cmd_remove_app(args):
    path = default_config(args.config)
    cfg = raw_config(path)
    if cfg.get("apps", {}).pop(args.name.lower(), None) is None:
        sys.exit(f"bypass: no saved app named '{args.name}'")
    save_config(path, cfg)
    desk = _desktop_path(args.name.lower())
    if os.path.exists(desk):
        os.unlink(desk)
    print(f"Removed {args.name}.")
    return 0


def _desktop_path(name):
    return os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"),
                        "applications", f"bypass-{name}.desktop")


def cmd_desktop(args):
    cfg = raw_config(default_config(args.config))
    app = (cfg.get("apps") or {}).get(args.name.lower())
    if not app:
        sys.exit(f"bypass: no saved app named '{args.name}' (see: bypass apps)")
    launcher = shutil.which("bypass") or os.path.expanduser("~/.local/bin/bypass")
    path = _desktop_path(args.name.lower())
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write("[Desktop Entry]\nType=Application\n"
                 f"Name={args.name.capitalize()} (bypass)\n"
                 f"Comment=Launch {args.name} through bypass\n"
                 f"Exec={launcher} {args.name.lower()}\n"
                 f"Icon={app.get('icon', 'network-vpn')}\n"
                 "Terminal=false\nCategories=Game;\n")
    print(f"Added '{args.name.capitalize()} (bypass)' to the app launcher ({path}).")
    return 0


def _nss_targets(which):
    if which == "firefox":
        ini = os.path.expanduser("~/.mozilla/firefox/profiles.ini")
        cp = configparser.ConfigParser()
        cp.read(ini)
        out = []
        for sec in cp.sections():
            if sec.startswith("Profile") and cp.has_option(sec, "Path"):
                p = cp.get(sec, "Path")
                if cp.get(sec, "IsRelative", fallback="1") == "1":
                    p = os.path.join(os.path.dirname(ini), p)
                if os.path.exists(os.path.join(p, "cert9.db")):
                    out.append(p)
        if not out:
            sys.exit("bypass: no Firefox profile with a certificate store found (start Firefox once first)")
        return out
    if which in ("chromium", "chrome", "helium", "brave"):
        return [os.path.expanduser("~/.pki/nssdb")]
    return [os.path.expanduser(which)]


def cmd_trust_browser(args):
    if not shutil.which("certutil"):
        sys.exit(f"bypass: needs certutil (install: {install_hint('nss')})")
    cfg = raw_config(default_config(args.config))
    crt, _, _ = ensure_ca(cfg, state_dir())
    for prof in _nss_targets(args.browser):
        os.makedirs(prof, exist_ok=True)
        db = f"sql:{prof}"
        if not os.path.exists(os.path.join(prof, "cert9.db")):
            subprocess.run(["certutil", "-N", "-d", db, "--empty-password"], check=True)
        subprocess.run(["certutil", "-D", "-d", db, "-n", "bypassd local CA"], capture_output=True)
        subprocess.run(["certutil", "-A", "-d", db, "-n", "bypassd local CA", "-t", "C,,", "-i", crt],
                       check=True)
        print(f"Trusted in {prof}")
    print("Restart the browser, then launch it with: bypass " + (args.browser if args.browser in (
        "firefox", "chromium", "helium") else "<browser>"))
    print("The certificate only works for your blocked-site list (name-constrained).")
    return 0


def cmd_untrust_browser(args):
    for prof in _nss_targets(args.browser):
        r = subprocess.run(["certutil", "-D", "-d", f"sql:{prof}", "-n", "bypassd local CA"],
                           capture_output=True)
        print(("Removed from " if r.returncode == 0 else "Not present in ") + prof)
    return 0


def capabilities():
    """What this machine can verify. Each check is a real probe, not a guess."""
    caps = {}
    for tool in ("pasta", "nft", "tc", "curl", "tor", "flatpak", "java", "go", "node", "wget"):
        caps[f"tool:{tool}"] = bool(shutil.which(tool))
    try:
        out = subprocess.run(["ip", "-6", "addr", "show", "scope", "global"],
                             capture_output=True, text=True, timeout=10).stdout
        caps["ipv6:global_address"] = "inet6" in out
    except (OSError, subprocess.SubprocessError):
        caps["ipv6:global_address"] = False
    try:
        socket.create_connection(("2606:4700:4700::1111", 443), timeout=5).close()
        caps["ipv6:external_reachable"] = True
    except OSError:
        caps["ipv6:external_reachable"] = False
    return caps


def cmd_selftest(args):
    caps = capabilities()
    for k, v in caps.items():
        print(f"{'yes' if v else 'NO ':3}  {k}")
    gaps = [k for k, v in caps.items() if not v and k.startswith("ipv6")]
    if gaps:
        print("\nreal-internet IPv6 cannot be tested on this machine: missing " + ", ".join(gaps))
    return 0


def namespace_selftest():
    """Start a private network once, as `bypass` does, and report what fails."""
    if os.geteuid() == 0:
        return False, "running as root: run bypass as your normal user"
    script = ("nft add table inet bypassd_test || { echo NFT; exit 1; }; "
              f"unshare --user --map-user={os.getuid()} --map-group={os.getgid()} -- true "
              "|| { echo USERNS; exit 1; }; echo OK")
    try:
        r = subprocess.run(["pasta", "--quiet", "--config-net", "--", "sh", "-c", script],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f"pasta could not start: {e}"
    out = r.stdout + r.stderr
    if "OK" in r.stdout:
        return True, "namespace, redirect rules and user switch all work"
    if "NFT" in r.stdout:
        return False, "nft does not work in the namespace (try: sudo modprobe nf_tables)"
    if "USERNS" in r.stdout:
        return False, "switching back to your user failed\n" + userns_hint()
    return False, "pasta could not create the namespace: " + out.strip()[:200] + "\n" + userns_hint()


def cmd_doctor(args):
    ok = True
    print("Required:")
    for tool, pkg, why in (("pasta", "passt", "private network namespace"),
                           ("nft", "nftables", "redirects HTTPS to the local proxy"),
                           ("openssl", "openssl", "creates the local certificate authority")):
        have = shutil.which(tool)
        ok &= bool(have)
        print(f"  {'ok ' if have else 'MISSING'}  {tool:9} {why}" + ("" if have else f"  -> {install_hint(pkg)}"))
    print("Optional:")
    for tool, pkg, why in (("tor", "tor", "--tor exit for sites the local trick cannot reach"),
                           ("certutil", "nss", "trust-browser for Firefox/Chromium"),
                           ("flatpak", "flatpak", "Flatpak apps such as Sober"),
                           ("notify-send", "libnotify", "desktop notifications on errors")):
        have = shutil.which(tool)
        print(f"  {'ok ' if have else '-- '}  {tool:11} {why}" + ("" if have else f"  -> {install_hint(pkg)}"))
    if ok:
        print("Private network test:")
        works, detail = namespace_selftest()
        ok &= works
        print(f"  {'ok ' if works else 'FAILED'}  {detail}")
    path = default_config(getattr(args, "config", None))
    cfg = raw_config(path)
    print(f"Config:  {path}  ({len(cfg.get('rules', []))} blocked sites, {len(cfg.get('apps') or {})} apps)")
    print(f"State:   {state_dir()}")
    launcher = shutil.which("bypass")
    print(f"Command: {launcher or 'not on PATH (run install.sh)'}")
    print("\nAll set." if ok else "\nInstall the missing tools above, then try again.")
    return 0 if ok else 1


def cmd_report(args):
    from . import report
    cfg_path = default_config(getattr(args, "config", None))
    if IS_WINDOWS:
        doctor = lambda: winlaunch.doctor(cfg_path)          # noqa: E731
    else:
        doctor = lambda: cmd_doctor(argparse.Namespace(config=getattr(args, "config", None)))  # noqa: E731
    print("bypass: collecting logs and settings (this takes a few seconds)...", file=sys.stderr)
    path, summary = report.build(state_dir(), cfg_path, doctor=doctor)
    for ln in summary or ["no bypass runs recorded yet: run the program with bypass first"]:
        print(ln)
    print(f"\nReport: {path}\n"
          "It holds bypass's logs, your proxy settings and the apps' own logs, with your user name,\n"
          "SteamID, e-mail addresses and login tokens removed. bypass does not send it anywhere;\n"
          "look through it, then share it with whoever helps you.")
    return 0


def cmd_windows_only(_args):
    print("bypass: this command is only needed on Windows.", file=sys.stderr)
    return 0


def cmd_run(args):
    """Raw mode (tests, scripts): explicit config, proxy log on stderr, exit code passthrough."""
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        sys.exit("usage: bypass run [--config F] [--pre CMD] [--ready COND] -- CMD [ARGS...]")
    cfg_path = default_config(args.config)
    cfg = load_config(cfg_path)
    ready = f"for _ in $(seq 180); do ({args.ready}) && break; sleep 1; done" if args.ready else None
    sys.exit(launch(cmd, cfg, cfg_path, pre=args.pre or (), ready=ready, verbose=True))


# ---------------------------------------------------------------------------- dispatch

def cmd_diagnose(args):
    from . import diagnose
    if not args.json:
        print(f"Testing {args.site} on this network...\n")
    try:
        r = diagnose.diagnose(args.site)
    except ValueError as e:
        sys.exit(f"bypass: {e}")
    if args.json:
        print(json.dumps(r, indent=2))
    else:
        diagnose.print_result(r)
    return 0


def cmd_exclude(args):
    """bypass exclude [site or program.exe] [--remove]"""
    from .exclusions import normalise_site
    path = default_config(args.config)
    cfg = raw_config(path)
    ex = cfg.setdefault("exclude", {"sites": [], "apps": []})
    ex.setdefault("sites", []), ex.setdefault("apps", [])
    if not args.item:
        for s in ex["sites"]:
            print(f"  site     {s}")
        for a in ex["apps"]:
            print(f"  program  {a.get('exe')}")
        if not ex["sites"] and not ex["apps"]:
            print("Nothing is excluded. Add a site or a program: bypass exclude library.example.edu")
        return 0
    item = args.item.strip().lower()
    if item.endswith(".exe"):
        exe = item.replace("/", "\\").rsplit("\\", 1)[-1]
        ex["apps"] = [a for a in ex["apps"] if (a.get("exe") or "").lower() != exe]
        if not args.remove:
            ex["apps"].append({"exe": exe, "name": exe[:-4]})
        item = exe
    else:
        try:
            item = normalise_site(item)
        except ValueError as e:
            sys.exit(f"bypass: {e}")
        ex["sites"] = [s for s in ex["sites"] if s != item] + ([] if args.remove else [item])
    save_config(path, cfg)
    print(f"{item} " + ("is no longer excluded." if args.remove else "skips bypass from now on."))
    return 0


SUBCOMMANDS = {"diagnose", "exclude", "help", "init", "check", "probe", "hosts", "block", "unblock", "apps", "add-app",
               "remove-app", "desktop", "trust-browser", "untrust-browser", "nss-trust", "doctor",
               "selftest", "run", "report", "autostart", "relay"}


LINUX_ONLY = {"init", "desktop", "trust-browser", "untrust-browser", "nss-trust", "selftest", "run"}
WINDOWS_ONLY = {"autostart"}


def build_parser():
    ap = argparse.ArgumentParser(prog="bypass", add_help=False)
    ap.add_argument("--config", default=None)
    # --config is also accepted after the subcommand; SUPPRESS keeps a top-level value intact.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="command")
    _add = sub.add_parser
    sub.add_parser = lambda *a, **k: _add(*a, parents=[common], **k)
    p = sub.add_parser("help"); p.set_defaults(fn=cmd_help)
    p = sub.add_parser("init"); p.set_defaults(fn=cmd_init)
    for name in ("check", "probe"):
        p = sub.add_parser(name)
        p.add_argument("hosts", nargs="+")
        p.add_argument("--raw", action="store_true", default=(name == "probe"))
        p.add_argument("--tor", action="store_true")
        p.set_defaults(fn=cmd_check)
    p = sub.add_parser("diagnose")
    p.add_argument("site"); p.add_argument("--json", action="store_true"); p.set_defaults(fn=cmd_diagnose)
    p = sub.add_parser("exclude")
    p.add_argument("item", nargs="?"); p.add_argument("--remove", action="store_true")
    p.set_defaults(fn=cmd_exclude)
    p = sub.add_parser("hosts"); p.set_defaults(fn=cmd_hosts)
    p = sub.add_parser("block")
    p.add_argument("domain")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--tunnel", action="store_true")
    g.add_argument("--decoy", "--relay", dest="decoy", action="store_true")
    g.add_argument("--split", action="store_true")
    p.set_defaults(fn=cmd_block)
    p = sub.add_parser("unblock"); p.add_argument("domain"); p.set_defaults(fn=cmd_unblock)
    p = sub.add_parser("apps"); p.set_defaults(fn=cmd_apps)
    p = sub.add_parser("add-app")
    p.add_argument("name"); p.add_argument("--tor", action="store_true")
    p.add_argument("cmd", nargs=argparse.REMAINDER)
    p.set_defaults(fn=cmd_add_app)
    p = sub.add_parser("remove-app"); p.add_argument("name"); p.set_defaults(fn=cmd_remove_app)
    p = sub.add_parser("desktop"); p.add_argument("name"); p.set_defaults(fn=cmd_desktop)
    for name, fn in (("trust-browser", cmd_trust_browser), ("nss-trust", cmd_trust_browser),
                     ("untrust-browser", cmd_untrust_browser)):
        p = sub.add_parser(name); p.add_argument("browser"); p.set_defaults(fn=fn)
    p = sub.add_parser("doctor"); p.set_defaults(fn=cmd_doctor)
    p = sub.add_parser("selftest"); p.set_defaults(fn=cmd_selftest)
    p = sub.add_parser("report"); p.set_defaults(fn=cmd_report)
    p = sub.add_parser("relay")
    p.add_argument("--off", action="store_true"); p.add_argument("--repair", action="store_true")
    p.set_defaults(fn=cmd_relay)
    p = sub.add_parser("autostart"); p.add_argument("rest", nargs="*"); p.set_defaults(fn=cmd_windows_only)
    p = sub.add_parser("run")
    p.add_argument("--ready", default=None)
    p.add_argument("--pre", action="append", default=[])
    p.add_argument("cmd", nargs=argparse.REMAINDER)
    p.set_defaults(fn=cmd_run)
    return ap


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # leading options shared by the friendly launcher
    verbose, tor, config, system, host_net, debug_net = False, None, None, False, False, False
    restart = False
    while argv and argv[0].startswith("-") and argv[0] != "--":
        a = argv.pop(0)
        if a in ("-v", "--verbose"):
            verbose = True
        elif a == "--tor":
            tor = True
        elif a == "--no-tor":
            tor = False
        elif a == "--system":
            system = True
        elif a == "--host-net":
            host_net = True
        elif a == "--debug-net":
            debug_net = True
        elif a == "--restart":
            restart = True
        elif a == "--config" and argv:
            config = argv.pop(0)
        elif a.startswith("--config="):
            config = a.split("=", 1)[1]
        elif a in ("-h", "--help"):
            return cmd_help()
        else:
            sys.exit(f"bypass: unknown option {a} (see: bypass help)")
    if not argv:
        return cmd_help()

    head = argv[0]
    if head == "app":
        # The desktop app (the same as the Start-menu "Bypass").
        from .gui.__main__ import main as app_main
        return app_main(argv[1:])
    if IS_WINDOWS:
        if head == "on":
            cfg_path = default_config(config)
            return winlaunch.run([], effective_config(load_config(cfg_path)), tor=bool(tor),
                                 verbose=verbose, hold=True, cfg_path=cfg_path)
        if head == "off":
            return winlaunch.turn_off()
        if head == "doctor":
            return winlaunch.doctor(default_config(config))
        if head == "autostart":
            rest = [a.lower() for a in argv[1:]]
            if rest in (["--off"], ["off"], ["steam", "--off"]):
                return winlaunch.autostart_off()
            if rest == ["steam"]:
                return winlaunch.autostart_on("steam")
            sys.exit("usage: bypass autostart steam | bypass autostart --off")
        if head in LINUX_ONLY:
            print(f"bypass: '{head}' is not needed on Windows (see: bypass help).", file=sys.stderr)
            return 0
    if head not in SUBCOMMANDS and head != "--":
        # `bypass firefox --tor` should work too. A literal --tor for the app: bypass -- app --tor
        rest = []
        for a in argv:
            if a == "--tor":
                tor = True
            elif a == "--no-tor":
                tor = False
            else:
                rest.append(a)
        argv = rest
        head = argv[0] if argv else head
    if head in SUBCOMMANDS and head != "--":
        args = build_parser().parse_args(([f"--config={config}"] if config else []) + argv)
        if head in ("check", "probe") and tor:
            args.tor = True
        return args.fn(args) or 0

    cfg_path = default_config(config)
    if head == "--":
        cmd = argv[1:]
        if not cmd:
            sys.exit("usage: bypass -- COMMAND [ARGS...]")
        return friendly_run(cmd, cfg_path, tor=tor, verbose=verbose, system=system, host_net=host_net,
                            debug_net=debug_net, restart=restart)
    apps = raw_config(cfg_path).get("apps") or {}
    if head.lower() in apps:
        app = apps[head.lower()]
        return friendly_run(list(app["cmd"]) + argv[1:], cfg_path, app=app, tor=tor,
                            verbose=verbose, label=head.lower(), system=system, host_net=host_net,
                            debug_net=debug_net, restart=restart)
    if shutil.which(head) or os.path.isfile(head) or (IS_WINDOWS and winlaunch.locate(head)):
        return friendly_run(argv, cfg_path, tor=tor, verbose=verbose, system=system, host_net=host_net,
                            debug_net=debug_net, restart=restart)
    sys.exit(f"bypass: '{head}' is not a bypass command, a saved app, or a program on your PATH.\n"
             "        See: bypass help")


if __name__ == "__main__":
    sys.exit(main())
