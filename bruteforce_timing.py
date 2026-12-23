# /// script
# requires-python = ">=3.10"
# dependencies = ["paramiko~=3.5"]  # 4.x+ dropped the SHA-1 kex and ssh-rsa this dropbear needs
# ///
"""Time how long it takes to find a G-010S-A's ONTUSER password by guessing the
3-character version code (characters 9-11 of IMAGEVERSION).

Only logs in and disconnects: it never runs a command on the stick.

    uv run bruteforce_timing.py --order blind                         # baseline: 1 connection
    uv run bruteforce_timing.py --order blind --workers 4 --kex group1  # faster
    uv run bruteforce_timing.py --limit 30 --verify JJI               # quick rate + lockout check

--workers N   parallel connections (dropbear limits unauthenticated connections per IP,
              probably 5; extra ones get refused and retried)
--kex group1  1024-bit DH handshake: much less work for the stick than group14 (2048-bit)

Narrowing the search (combine freely):
--pattern J??   only codes matching; ? = any character. "JJ?" = 26 codes, "??I" = 676
--start JAA     skip everything before this code in the chosen order

Pausing and resuming:
Press Ctrl-C to pause. Codes already tried are saved to bruteforce_state.json (also every
50 guesses, so a crash or power cut loses little). Run the same command again with --resume
to carry on. The state is kept per host, order, digits and pattern; it's deleted once found.

Results are appended to bruteforce_runs.csv next to this script (results) and bruteforce_state.json (pause/resume).
"""
import argparse
import csv
import itertools
import logging
import socket
import string
import sys
import json
import threading
import time
from collections import deque
from fnmatch import fnmatchcase
from datetime import datetime
from pathlib import Path

import paramiko

sys.path.insert(0, str(Path(__file__).parent))
from g010sa_ontuser_password import password  # noqa: E402

USER = "ONTUSER"
TRIES_PER_CONN = 10  # dropbear 2016.74 MAX_AUTH_TRIES
KEX = {
    "group14": ("diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"),
    "group1": ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"),
}


def candidates(order: str, digits: bool):
    alphabet = string.ascii_uppercase + (string.digits if digits else "")
    codes = ["".join(c) for c in itertools.product(alphabet, repeat=3)]
    if order == "likely":
        # Release letters move forward over time (FG, FH, FI, GC ... JJ). Start at JJ,
        # go forward first, then backward; the third letter (train) A-Z in order.
        def rank(code):
            a = alphabet.index(code[0]) * len(alphabet) + alphabet.index(code[1])
            base = alphabet.index("J") * len(alphabet) + alphabet.index("J")
            d = a - base
            return (d if d >= 0 else 10_000 - d, code[2])
        codes.sort(key=rank)
    return codes


def connect(host, port, timeout, kex="group14"):
    sock = socket.create_connection((host, port), timeout=timeout)
    t = paramiko.Transport(sock)
    t.banner_timeout = timeout
    t.auth_timeout = timeout
    so = t.get_security_options()
    so.kex = [k for k in KEX[kex] if k in paramiko.Transport._kex_info] or so.kex
    t.start_client(timeout=timeout)
    return t


class Run:
    """Shared state for the worker threads."""

    def __init__(self, codes):
        self.queue = deque(codes)
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.tried = 0
        self.conns = 0
        self.refused = 0
        self.found = None
        self.fatal = None
        self.last = ""
        self.done = set()

    def take(self):
        with self.lock:
            return self.queue.popleft() if self.queue and not self.stop.is_set() else None

    def give_back(self, code):
        with self.lock:
            self.queue.appendleft(code)


def worker(run: Run, a):
    t = None
    left = 0
    fails_in_row = 0
    while not run.stop.is_set():
        if t is None or not t.is_active():
            try:
                t = connect(a.host, a.port, a.timeout, a.kex)
                left = TRIES_PER_CONN
                fails_in_row = 0
                with run.lock:
                    run.conns += 1
            except paramiko.ssh_exception.IncompatiblePeer as e:
                run.fatal = f"SSH handshake not supported by this paramiko ({e}). No guesses sent."
                run.stop.set()
                break
            except Exception:
                # Refused or dropped before the banner: usually the per-IP limit on
                # unauthenticated connections. Back off and try again.
                t = None
                fails_in_row += 1
                with run.lock:
                    run.refused += 1
                if fails_in_row > 20:
                    run.fatal = "A worker failed to connect 20 times in a row (possible lockout)."
                    run.stop.set()
                    break
                time.sleep(min(0.5 * fails_in_row, 5))
                continue
        code = run.take()
        if code is None:
            break
        try:
            t.auth_password(USER, password(code))
            with run.lock:
                run.tried += 1
                run.found = run.found or code
            run.stop.set()
            break
        except paramiko.AuthenticationException:
            with run.lock:
                run.tried += 1
                run.last = code
                run.done.add(code)
            left -= 1
            if left == 0:
                t.close()
                t = None
        except Exception:
            # connection dropped mid-try: put the code back and reconnect
            run.give_back(code)
            try:
                t.close()
            except Exception:
                pass
            t = None
    if t:
        try:
            t.close()
        except Exception:
            pass


def verify_login(a, code):
    try:
        tv = connect(a.host, a.port, a.timeout, a.kex)
        tv.auth_password(USER, password(code))
        tv.close()
        return "login OK"
    except paramiko.AuthenticationException:
        return "REFUSED (possible lockout)"
    except Exception as e:
        return f"error: {e}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.1.10")
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--order", choices=["blind", "likely"], default="blind")
    ap.add_argument("--digits", action="store_true", help="also try 0-9 (46,656 codes)")
    ap.add_argument("--limit", type=int, default=0, help="stop after N guesses")
    ap.add_argument("--workers", type=int, default=1, help="parallel connections")
    ap.add_argument("--kex", choices=list(KEX), default="group14", help="handshake to prefer")
    ap.add_argument("--pattern", help="only try codes matching this, ? = any character (e.g. J??, JJ?, ??I)")
    ap.add_argument("--start", metavar="CODE", help="start at this code in the chosen order")
    ap.add_argument("--resume", action="store_true", help="skip codes a paused run already tried")
    ap.add_argument("--state", default=str(Path(__file__).with_name("bruteforce_state.json")), help="state file")
    ap.add_argument("--verify", metavar="CODE", help="after the run, log in once with this code's password to check there's no lockout")
    ap.add_argument("--timeout", type=float, default=15)
    a = ap.parse_args()
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)

    codes = candidates(a.order, a.digits)
    if a.pattern:
        pat = a.pattern.upper()
        if len(pat) != 3:
            sys.exit("--pattern must be 3 characters, e.g. J?? or ??I")
        codes = [c for c in codes if fnmatchcase(c, pat)]
    if a.start:
        st = a.start.upper()
        if st not in codes:
            sys.exit(f"--start {st} isn't in the list of codes for this order/pattern")
        codes = codes[codes.index(st):]

    state_path = Path(a.state)
    key = f"{a.host}|{a.order}|digits={a.digits}|pattern={(a.pattern or '???').upper()}"
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    already = set(state.get(key, {}).get("done", [])) if a.resume else set()
    prev_minutes = state.get(key, {}).get("minutes", 0.0) if a.resume else 0.0
    if a.resume:
        if not already:
            print(f"No saved progress for {key}; starting fresh.")
        else:
            print(f"Resuming: skipping {len(already)} codes already tried ({prev_minutes:.1f} min of earlier runs).")
        codes = [c for c in codes if c not in already]
    if a.limit:
        codes = codes[: a.limit]
    if a.verify:
        codes = [c for c in codes if c != a.verify.upper()]
    total = len(codes)
    print(f"{total} guesses, order={a.order}, digits={a.digits}, workers={a.workers}, kex={a.kex}, host={a.host}")

    run = Run(codes)
    start = time.monotonic()
    threads = [threading.Thread(target=worker, args=(run, a), daemon=True) for _ in range(a.workers)]
    for th in threads:
        th.start()
        time.sleep(0.2)  # stagger the first handshakes
    def save(final=False):
        with run.lock:
            done = sorted(already | run.done)
        st = json.loads(state_path.read_text()) if state_path.exists() else {}
        if run.found:
            st.pop(key, None)
        else:
            st[key] = {"done": done, "minutes": round(prev_minutes + (time.monotonic() - start) / 60, 2),
                       "updated": datetime.now().isoformat(timespec="seconds")}
        if st:
            tmp = state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(st))
            tmp.replace(state_path)
        elif state_path.exists():
            state_path.unlink()

    paused = False
    next_report = 50
    next_save = 50
    try:
      while any(th.is_alive() for th in threads):
        time.sleep(0.5)
        if run.tried >= next_save:
            save()
            next_save = (run.tried // 50 + 1) * 50
        if run.tried >= next_report:
            el = time.monotonic() - start
            rate = run.tried / el
            eta = (total - run.tried) / rate
            print(f"  {run.tried}/{total}  last={run.last}  {rate:.2f} tries/s  {el/60:.1f} min elapsed  "
                  f"~{eta/60:.0f} min left (worst case)  conns={run.conns} refused={run.refused}")
            next_report = (run.tried // 50 + 1) * 50
    except KeyboardInterrupt:
        paused = True
        print("\nPausing: letting workers finish their current guess...")
        run.stop.set()
    for th in threads:
        th.join(timeout=a.timeout)
    save()

    el = time.monotonic() - start
    rate = run.tried / el if el else 0
    print()
    if run.fatal:
        print(run.fatal)
    if run.found:
        print(f"FOUND: version code {run.found} after {run.tried} guesses in {el/60:.1f} min ({rate:.2f} tries/s)")
        if already:
            print(f"  Across all runs: {len(already) + run.tried} guesses, {prev_minutes + el/60:.1f} min")
    else:
        print(f"Not found in {run.tried} guesses, {el/60:.1f} min ({rate:.2f} tries/s)")
    if paused and not run.found:
        left = total - run.tried
        print(f"Paused. {len(already | run.done)} codes tried in total, {left} left in this search.")
        print("To carry on, run the same command again with --resume added.")
    if rate:
        print(f"At this rate: all 17,576 letter codes = {17576/rate/3600:.1f} h, with digits = {46656/rate/3600:.1f} h")
    print(f"Connections: {run.conns} made, {run.refused} refused/failed")

    verified = ""
    if a.verify and not paused:
        time.sleep(1)
        verified = verify_login(a, a.verify.upper())
        print(f"Verify with {a.verify.upper()}: {verified}")

    log = Path(__file__).with_name("bruteforce_runs.csv")
    header = ["when", "order", "digits", "limit", "workers", "kex", "pattern", "start", "resumed_skip",
              "guesses", "connections", "refused", "minutes", "tries_per_s", "found", "paused", "verify"]
    row = [datetime.now().isoformat(timespec="seconds"), a.order, a.digits, a.limit, a.workers, a.kex,
           a.pattern or "", a.start or "", len(already), run.tried, run.conns, run.refused,
           f"{el/60:.2f}", f"{rate:.3f}", run.found or "", paused, verified]
    if log.exists() and log.read_text().splitlines()[:1] != [",".join(header)]:
        log = log.with_name("bruteforce_runs_v3.csv")  # older files have earlier columns
    new = not log.exists()
    with log.open("a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(header)
        w.writerow(row)


if __name__ == "__main__":
    main()
