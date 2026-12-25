"""How does this network treat a website? `bypass diagnose <site>`

Runs the steps a browser would, one at a time, and compares each with a variation that tells
the possible causes apart:

  name lookup      the system's DNS answer, against an independent resolver (DNS over HTTPS)
  connection       does the server's address accept a TCP connection at all?
  secure handshake with the site's real name, and with an unrelated name to the SAME address:
                   if only the real name fails, the network reads the name (SNI filtering)
  certificate      is it the site's own, or one the network made up (interception)?
  split handshake  the same bytes in small pieces: does the filter put them back together?

Every step reports what was observed; the conclusion names the simplest cause that explains all
of it and says when the evidence is not enough. Nothing is changed on the PC or the network.
"""
import json
import socket
import ssl
import time

from . import probe, x509lite
from .exclusions import is_local, normalise_site

NEUTRAL_NAME = "example.com"
STRATEGIES = ("head8", "tcp1", "tls1", "bytewise")
STRATEGY_WORDS = {"head8": "first 8 bytes sent one by one", "tcp1": "first byte sent separately",
                  "tls1": "two TLS records", "bytewise": "sent byte by byte"}


def _name_text(der_name):
    """The most telling part of an X.509 name (common name, else organisation)."""
    found = {}
    for _tag, rdn in x509lite._children(der_name):
        for _t, attr in x509lite._children(rdn):
            parts = x509lite._children(attr)
            if len(parts) == 2:
                found[parts[0][1]] = parts[1][1].decode("utf-8", "replace")
    return found.get(b"\x55\x04\x03") or found.get(b"\x55\x04\x0a") or "unknown"


def issuer_of(der):
    """Who issued a certificate (DER), as text."""
    try:
        cert = x509lite._children(x509lite._read(der, 0)[1])
        fields = x509lite._children(cert[0][1])
        fields = fields[1:] if fields[0][0] == 0xA0 else fields
        return _name_text(fields[2][1])
    except (IndexError, ValueError):
        return "unknown"


def handshake(ip, name, strategy="plain", port=443, timeout=5, verify=True):
    """One TLS handshake naming `name`. {"result": verified | untrusted | answered | alert |
    reset | closed | timeout | error, "issuer", "ms"}. "answered": certificate not checked."""
    t0 = time.monotonic()

    def out(result, **kw):
        return {"result": result, "ms": round((time.monotonic() - t0) * 1000), **kw}
    try:
        raw = probe.split_socket(ip, port, strategy, timeout)
    except socket.timeout:
        return out("timeout")
    except ConnectionRefusedError:
        return out("refused")
    except OSError as e:
        return out("error", detail=type(e).__name__)
    try:
        if verify:
            ctx = probe.verify_context()
        else:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        inc, pending = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = ctx.wrap_bio(inc, pending, server_side=False, server_hostname=name)
        try:
            tls.do_handshake()
        except ssl.SSLWantReadError:
            pass
        probe.send_split(raw, pending.read(), name, strategy)
        if not probe.client_handshake(tls, inc, pending, raw, name, strategy):
            return out("closed")
        issuer = issuer_of(tls.getpeercert(True) or b"")
        return out("verified" if verify else "answered", issuer=issuer)
    except ssl.SSLCertVerificationError as e:
        again = handshake(ip, name, strategy, port, timeout, verify=False)
        return out("untrusted", issuer=again.get("issuer", "unknown"), detail=e.verify_message)
    except ssl.SSLError as e:
        return out("alert", detail=(e.reason or "TLS error").replace("_", " ").lower())
    except (ConnectionResetError, BrokenPipeError):
        return out("reset")
    except socket.timeout:
        return out("timeout")
    except OSError as e:
        return out("error", detail=type(e).__name__)
    finally:
        raw.close()


def system_addresses(host):
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return []
    return list(dict.fromkeys(i[4][0] for i in infos))


def independent_addresses(host, timeout=5):
    """The answer of a public resolver over HTTPS (this network cannot change it unnoticed).
    None: the resolver could not be reached, so there is nothing to compare with."""
    for ip in ("1.1.1.1", "1.0.0.1"):
        try:
            raw = socket.create_connection((ip, 443), timeout=timeout)
            with ssl.create_default_context().wrap_socket(raw, server_hostname="cloudflare-dns.com") as s:
                s.settimeout(timeout)
                s.sendall(f"GET /dns-query?name={host}&type=A HTTP/1.1\r\nHost: cloudflare-dns.com\r\n"
                          "Accept: application/dns-json\r\nConnection: close\r\n\r\n".encode())
                data = b""
                while True:
                    d = s.recv(65536)
                    if not d:
                        break
                    data += d
            body = data.split(b"\r\n\r\n", 1)[1]
            answer = json.loads(body[body.index(b"{"):body.rindex(b"}") + 1])
            return [a["data"] for a in answer.get("Answer", []) if a.get("type") == 1]
        except (OSError, ValueError, IndexError, KeyError):
            continue
    return None


def conclude(f):
    """(verdict, headline, explanation) from the findings. Pure logic, tested on its own."""
    host = f["host"]
    if f.get("local"):
        return ("local", "On your local network",
                f"{host} is at a private address, so no internet filter is involved.")
    if not f["dns"]["system"] or f["dns"]["sinkhole"]:
        if f["dns"]["independent"]:
            return ("dns", "Blocked by name lookup (DNS)",
                    f"This network's DNS gives no usable address for {host}, but an independent "
                    "resolver does.")
        if f["dns"]["independent"] is None:
            return ("offline", "No answer to the name lookup",
                    "Neither this network's DNS nor an independent resolver answered. You may be "
                    "offline, or need to sign in to this network first.")
        return ("missing", "The site doesn't exist", f"No resolver knows an address for {host}.")
    plain, neutral = f["tls"], f.get("neutral") or {}
    working = f.get("splits_ok") or []
    if plain["result"] == "verified":
        return ("open", "Not blocked", f"{host} opens normally, with its own valid certificate.")
    if not f["tcp"]["ok"]:
        return ("address", "The address doesn't answer",
                "No connection to the server could be made. The network may block its address, or "
                "the server may be down; these look the same from here.")
    if plain["result"] == "untrusted":
        if working:
            return ("intercepted", "Intercepted: the certificate is replaced",
                    f"The network answers for {host} with a certificate from \"{plain['issuer']}\". "
                    "With the name split up, the site's real certificate arrives.")
        if f.get("control", {}).get("result") == "untrusted":
            return ("portal", "All secure traffic is intercepted",
                    f"An unrelated site also gets a certificate from \"{f['control']['issuer']}\". "
                    "You probably have to sign in to this network first.")
        return ("untrusted", "The certificate isn't trusted",
                f"Every way of asking gets a certificate from \"{plain['issuer']}\". Either the site "
                "uses its own certificate authority, or the network replaces it every time.")
    if working or neutral.get("result") in ("verified", "untrusted", "answered", "alert"):
        how = {"reset": "the connection is cut", "closed": "the connection is closed",
               "timeout": "the answer never arrives"}.get(plain["result"], "the handshake fails")
        text = (f"The server's address is reachable, but as soon as a connection names {host}, "
                f"{how}. With another name, or with the name split up, the server answers.")
        if not working:
            text = (f"The server's address is reachable, but as soon as a connection names {host}, "
                    f"{how}. Splitting the name does not help, so the filter reassembles it.")
        return ("sni", "Blocked by name (SNI filtering)", text)
    return ("unclear", "Can't tell what is wrong",
            "The server accepts connections but no handshake succeeds, whatever name is used. The "
            "server itself may be the problem.")


def diagnose(site, progress=None, port=443, ip=None, timeout=5):
    """Run every step. Returns {host, verdict, headline, text, steps: [{title, state, text}], ...}."""
    host = normalise_site(site)
    steps = []

    def step(title, state, text):
        steps.append({"title": title, "state": state, "text": text})
        if progress:
            progress(steps[-1])

    f = {"host": host}
    system = [ip] if ip else system_addresses(host)
    bad = [a for a in system if a.startswith("0.")]
    good = [a for a in system if a not in bad]
    f["dns"] = {"system": good, "sinkhole": bool(bad) and not good, "independent": None}
    f["local"] = bool(good) and ip is None and is_local(good[0])
    if not good:
        f["dns"]["independent"] = independent_addresses(host, timeout)
    if good:
        step("Name lookup", "ok", f"{host} is at {', '.join(good[:3])}"
             + (" (your local network)" if f["local"] else "") + ".")
    else:
        other = f["dns"]["independent"]
        step("Name lookup", "bad", ("The network's DNS answered with an unusable address" if bad
                                    else "The network's DNS gave no address")
             + (f"; an independent resolver says {', '.join(other[:3])}." if other else "."))
    if good:
        target = good[0]
        t0 = time.monotonic()
        try:
            socket.create_connection((target, port), timeout=timeout).close()
            f["tcp"] = {"ok": True}
            step("Connection", "ok", f"The server accepts connections ({round((time.monotonic() - t0) * 1000)} ms).")
        except OSError as e:
            f["tcp"] = {"ok": False}
            why = ("no answer" if isinstance(e, socket.timeout) else
                   "refused" if isinstance(e, ConnectionRefusedError) else type(e).__name__)
            step("Connection", "bad", f"No connection to {target} ({why}).")
        f["tls"] = handshake(target, host, "plain", port, timeout) if f["tcp"]["ok"] else {"result": "none"}
        r = f["tls"]
        if f["tcp"]["ok"]:
            step("Handshake with the real name", "ok" if r["result"] == "verified" else "bad", {
                "verified": f"Works. Certificate issued by {r.get('issuer')}.",
                "untrusted": f"Answered, but with a certificate from \"{r.get('issuer')}\" that isn't trusted.",
                "reset": "Cut off right after the name was sent.",
                "closed": "Closed without an answer.",
                "timeout": "No answer.",
            }.get(r["result"], f"Failed ({r.get('detail') or r['result']})."))
        if f["tcp"]["ok"] and r["result"] != "verified" and not f["local"]:
            n = f["neutral"] = handshake(target, NEUTRAL_NAME, "plain", port, timeout, verify=False)
            step("Handshake with an unrelated name",
                 "ok" if n["result"] in ("answered", "alert") else "bad",
                 "The same server answers, so only the name makes the difference."
                 if n["result"] in ("answered", "alert") and r["result"] != "untrusted" else
                 "The server answers." if n["result"] in ("answered", "alert") else
                 f"Fails too ({n['result']}).")
            f["splits_ok"] = []
            for st in STRATEGIES:
                if handshake(target, host, st, port, timeout)["result"] == "verified":
                    f["splits_ok"].append(st)
            ok = f["splits_ok"]
            step("Handshake with the name split up", "ok" if ok else "bad",
                 "Works: " + ", ".join(STRATEGY_WORDS[s] for s in ok) + "." if ok else
                 "No way of splitting it helps.")
            if r["result"] == "untrusted" and not ok and ip is None:
                c = system_addresses(NEUTRAL_NAME)
                if c:
                    f["control"] = handshake(c[0], NEUTRAL_NAME, "plain", 443, timeout)
                    step("An unrelated site", "ok" if f["control"]["result"] == "verified" else "bad",
                         "Has its own valid certificate." if f["control"]["result"] == "verified" else
                         "Also gets an untrusted certificate." if f["control"]["result"] == "untrusted" else
                         f"Doesn't work either ({f['control']['result']}).")
    verdict, headline, text = conclude(f)
    return {"host": host, "verdict": verdict, "headline": headline, "text": text, "steps": steps,
            "bypass_helps": verdict in ("sni", "intercepted") and bool(f.get("splits_ok")), "findings": f}


def print_result(r):
    for s in r["steps"]:
        print(f"  {'ok ' if s['state'] == 'ok' else ' x '}  {s['title']:34} {s['text']}")
    print(f"\n{r['host']}: {r['headline']}\n{r['text']}")
