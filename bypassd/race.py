"""Race connection methods instead of probing them one after another.

The first connection to a blocked site used to run a verified test for direct, then each split
strategy in turn (0.3-1.3 s each), and only then make the app's own connection: 2-5 s in all.
Many apps give up sooner (Roblox allows 1.5 s for connect + TLS handshake).

Here every candidate method starts in parallel, staggered a little, and for each one two
connections run side by side:

  app leg      the app's own ClientHello, sent with that method. Its first answer bytes are
               held, not forwarded yet.
  verify leg   bypass's own TLS handshake with the same method, checked against the public
               roots. A network that intercepts (answers with its own certificate) fails here.

A method wins when its app leg got a TLS answer AND its verify leg passed. The winner's held
bytes go to the app and the connection is spliced; every other connection is closed. Total time
is about the slower of the two legs (3 round trips), not the sum over all methods.

With `verify=False` (a method already verified for this site and network) only app legs run.
"""
import threading
import time

from .probe import send_split, split_socket, verified_tls

# (strategy, start delay in seconds). Direct and the usual winner first; slower ones later.
DEFAULT_PLAN = (("plain", 0.0), ("head8", 0.0), ("tls1", 0.15), ("tcp1", 0.15),
                ("bytewise", 0.4), ("bytewise_slow", 0.9))


class RaceResult:
    def __init__(self, strategy, sock, first, elapsed, verify_failed, unverified=False, failed=()):
        self.strategy, self.sock, self.first, self.elapsed = strategy, sock, first, elapsed
        self.failed = set(failed)           # strategies that were tried and did not work
        self.verify_failed = verify_failed   # strategies whose certificate check failed
        # True: no certificate passed the public roots by ANY method, splits included. A
        # network intercepts by reading the name, which a split hides; so the site uses its
        # own CA (Windows Update, Microsoft services, some game launchers). The app's own
        # connection is passed through untouched and the app checks the certificate itself.
        self.unverified = unverified


def _looks_like_tls_answer(data):
    # A TLS record: handshake (22) or alert (21), version 3.x. Anything else (an HTTP block page,
    # garbage) is not the real server's answer.
    return len(data) >= 5 and data[0] in (21, 22) and data[1] == 3


def _own_ca_fallback(plan, app, bad, intercepted):
    """The strategy whose app leg to pass through, called only once EVERY method has
    finished without a winner: the certificate check failed on the certificate itself for the
    direct method and for every split that completed a handshake (a split hides the name, so
    a network that reads names cannot be choosing the certificate). Direct first. Else None.
    Not used when any split was blocked differently (reset, silence): that looks like a filter,
    and the relay or tunnel tiers get their turn."""
    tried = [p[0] for p in plan]
    splits = [st for st in tried if st != "plain"]
    if "plain" not in intercepted or not any(st in intercepted for st in splits):
        return None
    if any(st in bad and st not in intercepted and st != "tls1" for st in splits):
        return None                 # tls1 alone is refused by some servers (record splitting)
    for st in tried:
        if st in app:
            return st
    return None


def race(ip, port, host, hello, plan=DEFAULT_PLAN, verify=True, timeout=8.0, log=None,
         allow_own_ca=True):
    """Returns a RaceResult for the first method that works, or None if none did in time.
    plan: (strategy, delay[, verify]) entries. hello=None runs verify legs only (pre-warming).
    allow_own_ca: pass a site with its own certificate authority through (see RaceResult)."""
    t0 = time.monotonic()
    lock = threading.Lock()
    done = threading.Event()
    state = {"winner": None}
    app = {}          # strategy -> (sock, first bytes) once its app leg has an answer
    ok = set()        # strategies whose verify leg passed
    bad = set()       # strategies whose verify leg failed (blocked or intercepted)
    app_bad = set()   # strategies whose app leg got no TLS answer
    intercepted = set()
    socks = []        # every app-leg socket, for cleanup
    plan = [(p[0], p[1], p[2] if len(p) > 2 else verify) for p in plan]
    needs_verify = {st for st, _, v in plan if v}
    pending = {st for st, _, _ in plan}

    def maybe_win(strategy):
        # caller holds the lock
        app_ok = hello is None or strategy in app          # hello None: verify-only race
        if state["winner"] is None and app_ok and (strategy not in needs_verify or strategy in ok):
            state["winner"] = strategy
            done.set()

    def finished(strategy):
        # caller holds the lock: this strategy cannot win any more
        pending.discard(strategy)
        if state["winner"] is None and not pending:
            done.set()      # nothing left to wait for

    def app_leg(strategy, delay):
        if hello is None or done.wait(delay):
            return
        try:
            s = split_socket(ip, port, strategy, timeout)
        except OSError:
            with lock:
                app_bad.add(strategy)
                finished(strategy)
            return
        with lock:
            if done.is_set():
                s.close()
                return
            socks.append(s)
        try:
            s.settimeout(timeout)
            send_split(s, hello, host, strategy)
            first = s.recv(65536)
        except OSError:
            first = b""
        with lock:
            if not (first and _looks_like_tls_answer(first)):
                app_bad.add(strategy)
            if first and _looks_like_tls_answer(first):
                app[strategy] = (s, first)
                maybe_win(strategy)
            else:
                finished(strategy)

    def verify_leg(strategy, delay):
        if strategy not in needs_verify or done.wait(delay):
            return
        r = verified_tls(ip, host, strategy, timeout=timeout, port=port)
        with lock:
            if r is True:
                ok.add(strategy)
                maybe_win(strategy)
            else:
                bad.add(strategy)
                if r == "intercepted":
                    intercepted.add(strategy)
                finished(strategy)

    threads = []
    for strategy, delay, _v in plan:
        for fn in (app_leg, verify_leg):
            t = threading.Thread(target=fn, args=(strategy, delay), daemon=True)
            t.start()
            threads.append(t)
    done.wait(timeout + 2)
    with lock:
        winner = state["winner"]
        done.set()                                  # stop legs that have not started
        # Decided once, under the lock, together with the winner.
        own_ca = (_own_ca_fallback(plan, app, bad, intercepted)
                  if not winner and hello is not None and allow_own_ca and not pending else None)
        keep = app[winner or own_ca][0] if (winner or own_ca) in app else None
        failed = set(bad | app_bad)
        for s in socks:
            if s is not keep:
                try:
                    s.close()
                except OSError:
                    pass
    elapsed = time.monotonic() - t0
    if own_ca:
        sock, first = app[own_ca]
        sock.settimeout(None)
        if log:
            log(f"{host}:{port} certificate not from a public root by any method "
                f"(the site's own CA): passed through, the app checks it")
        return RaceResult(own_ca, sock, first, elapsed, sorted(intercepted), unverified=True,
                          failed=failed)
    if not winner:
        if log:
            log(f"{host}:{port} race: no method worked in {elapsed:.2f}s"
                + (f" (intercepted: {', '.join(sorted(intercepted))})" if intercepted else ""))
        return None
    if hello is None:
        return RaceResult(winner, None, b"", elapsed, sorted(intercepted))
    sock, first = app[winner]
    sock.settimeout(None)
    return RaceResult(winner, sock, first, elapsed, sorted(intercepted), failed=failed)
