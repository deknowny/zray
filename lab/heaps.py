"""What fewer heaps of glibc, or fewer threads, cost and save in `zray run` on Linux.

    XRAY=... ZRAY=... python3 -I lab/heaps.py KIND > rows.jsonl
    python3 -I lab/heaps.py --table rows.jsonl

glibc gives threads heaps of their own and keeps what they held. Every turn runs each variant once,
in a random order, always in a new process: 30 times 200 connections at once, the memory that stays,
then one stream and eight. `as it is` runs under two names: the difference between the two is the
noise of this machine, and no smaller difference between variants means anything.
XRAY is only the server here.
"""
import asyncio
import json
import multiprocessing
import os
import pathlib
import random
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import speed  # noqa: E402

VARIANTS = {"as it is": {}, "as it is, again": {}}
VARIANTS |= {f"{n} heaps": {"MALLOC_ARENA_MAX": str(n)} for n in (1, 2, 4)}
VARIANTS |= {f"{n} threads": {"TOKIO_WORKER_THREADS": str(n)} for n in (1, 2)}  # 4 is what a runner has by itself
TURNS = int(os.environ.get("TURNS", "5"))
ROUNDS = int(os.environ.get("ROUNDS", "30"))
AT_ONCE = int(os.environ.get("AT_ONCE", "200"))
STREAM = 400 * speed.MB
BUDGET = float(os.environ.get("BUDGET", "2400"))


def burst(proxy, target, count=None, both=True):
    """`count` connections at the same moment, all held until the last has its answer; seconds to each.
    With `both` the target closes too, and nothing is left to wait for. Without, only the application
    does: over TLS some transports cannot say so, and the client then waits for a late answer."""
    count = count or AT_ONCE
    took, errors = [], []
    start, held = threading.Barrier(count), threading.Barrier(count)

    def one():
        start.wait()
        began, sock = time.monotonic(), None
        try:
            sock = socket.create_connection(("127.0.0.1", proxy or target), timeout=speed.PATIENCE)
            if proxy:
                sock.sendall(b"\x05\x01\x00")
                speed.exactly(sock, 2)
                sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target.to_bytes(2, "big"))
                if (code := speed.exactly(sock, 10)[1]):
                    raise OSError(f"socks {code}")
            sock.sendall(b"D 1000\n")
            speed.exactly(sock, 1000)
            took.append(time.monotonic() - began)
        except OSError as error:
            errors.append(str(error)[:60])
        finally:
            held.wait()  # the failed ones too, or the others would wait for ever
            if sock:
                try:
                    if both:
                        sock.sendall(b"x")  # the target was waiting for this, and closes
                        sock.recv(1)
                except OSError:
                    pass
                sock.close()

    threads = [threading.Thread(target=one, daemon=True) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return took, errors


def streams(proxy, target, way, count):
    """MB/s of `count` connections together."""
    errors = []

    def one():
        try:
            speed.exchange(proxy, target, way, STREAM // count)
        except OSError as error:
            errors.append(str(error)[:60])

    threads = [threading.Thread(target=one, daemon=True) for _ in range(count)]
    start = time.monotonic()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if errors:
        raise OSError(errors[0])
    return round(STREAM / speed.MB / (time.monotonic() - start), 1)


def measure(pid, proxy, target):
    row = {"rss_start": speed.rss_mb(pid)}
    took, errors = [], []
    for _ in range(ROUNDS):
        answered, failed = burst(proxy, target)
        took += answered
        errors += failed
        time.sleep(1)
    time.sleep(4)
    row["rss_stays"] = speed.rss_mb(pid)
    row["rss_added"] = round(row["rss_stays"] - row["rss_start"], 1)
    row |= {"answered": len(took), "failed": len(errors), "errors": sorted(set(errors))[:3]}
    if len(took) > 100:
        cuts = statistics.quantiles(took, n=100)
        row |= {"open_p50": round(cuts[49] * 1000, 1), "open_p99": round(cuts[98] * 1000, 1)}
    for name, way in (("down", b"D"), ("up", b"U")):
        for count in (1, 8):
            before = speed.cpu_ms(pid)
            row[f"{name}_{count}"] = streams(proxy, target, way, count)
            row[f"{name}_{count}_cpu"] = round((speed.cpu_ms(pid) - before) / STREAM * speed.MB, 3)
    return row


WAITING = tuple((build, count) for build in ("before", "after") for count in (0, 100, 1000, 4000))  # tunnels whose application left and whose target did not


PARTS = os.environ.get("PARTS", "").split()  # programs with only a part of the change, named part-NAME
HELD = tuple((build, case) for build in ("before", "before, again", *PARTS, "after") for case in ("silent", "silent after 1 MB", "down", "up", "speed", "downloads")
             if case in os.environ.get("CASES", case).split(","))
FLOWS = 50


def dial(proxy, target, line):
    sock = socket.create_connection(("127.0.0.1", proxy), timeout=speed.PATIENCE)
    sock.sendall(b"\x05\x01\x00")
    speed.exactly(sock, 2)
    sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target.to_bytes(2, "big"))
    if (code := speed.exactly(sock, 10)[1]):
        raise OSError(f"socks {code}")
    sock = speed.inside(sock)
    sock.sendall(line)
    return sock


def held(pid, proxy, target, case):
    """Memory a connection takes, silent or busy, KB; or the speed of one stream."""
    start = speed.rss_mb(pid)
    row = {"rss_start": start}
    if case == "speed":
        for name, way in (("down", b"D"), ("up", b"U")):
            before = speed.cpu_ms(pid)
            row[name] = streams(proxy, target, way, 1)
            row[f"{name}_cpu"] = round((speed.cpu_ms(pid) - before) / STREAM * speed.MB, 3)
            row[f"rss_after_{name}"] = speed.rss_mb(pid)
        return row
    if case == "downloads":  # one long, and ten short ones, each over a connection of its own
        for name, size, count in (("long", STREAM, 1), ("short", 30 * speed.MB, 10))[:1 if PARTS else 2]:
            before, start = speed.cpu_ms(pid), time.monotonic()
            for _ in range(count):
                speed.exchange(proxy, target, b"D", size)
            row[name] = round(size * count / speed.MB / (time.monotonic() - start), 1)
            row[f"{name}_cpu"] = round((speed.cpu_ms(pid) - before) * speed.MB / (size * count), 3)
        return row
    if case.startswith("silent"):
        size, socks = 1000 if case == "silent" else speed.MB, []
        for _ in range(AT_ONCE):
            socks.append(dial(proxy, target, b"D %d\n" % size))
            left = size
            while left:
                got = len(socks[-1].recv(min(left, 1 << 16)))
                if not got:
                    raise OSError("closed early")
                left -= got
        time.sleep(5)  # buffers may be given back only after a second or two of silence
        row["kb_each"] = round((speed.rss_mb(pid) - start) * 1024 / AT_ONCE, 1)
        for sock in socks:
            sock.close()
        return row
    until, moved, errors = time.monotonic() + 8, [], []

    def flow():
        block, count = bytearray(1 << 18), 0
        try:
            with dial(proxy, target, b"%s %d\n" % (b"D" if case == "down" else b"U", 1 << 40)) as sock:
                while time.monotonic() < until:
                    got = sock.recv_into(block) if case == "down" else sock.send(block)
                    if not got:
                        raise OSError("closed early")
                    count += got
        except OSError as error:
            errors.append(str(error)[:60])
        moved.append(count)

    threads = [threading.Thread(target=flow, daemon=True) for _ in range(FLOWS)]
    for thread in threads:
        thread.start()
    seen = []
    while time.monotonic() < until - 0.5:
        time.sleep(0.25)
        seen.append(speed.rss_mb(pid))
    for thread in threads:
        thread.join()
    if errors:
        raise OSError(errors[0])
    row |= {"kb_each": round((statistics.median(seen[len(seen) // 2:]) - start) * 1024 / FLOWS, 1),
            "kb_each_most": round((max(seen) - start) * 1024 / FLOWS, 1), "mb_s": round(sum(moved) / speed.MB / 8, 1)}
    return row


def profile(pid, proxy, target, waiting):
    """Where the processor's time goes while one stream runs beside `waiting` silent tunnels."""
    for _ in range(waiting // 100):
        burst(proxy, target, 100, both=False)
    row = {"waiting": waiting}
    for name, way in (("down", b"D"), ("up", b"U")):
        data = f"perf-{name}-{waiting}.data"
        perf = subprocess.Popen(["sudo", "perf", "record", "-q", "-F", "499", "--call-graph", "dwarf,16384",
                                 "-o", data, "-p", str(pid), "--", "sleep", "12"], stderr=subprocess.DEVNULL)
        end, moved, start = time.monotonic() + 12, 0, time.monotonic()
        while time.monotonic() < end:
            speed.exchange(proxy, target, way, 20 * speed.MB)
            moved += 20
        row[name] = round(moved / (time.monotonic() - start), 1)
        perf.wait()
    return row


def beside(pid, proxy, target, waiting):
    """One stream down and up while `waiting` tunnels wait for a late answer."""
    failed = sum(len(burst(proxy, target, 100, both=False)[1]) for _ in range(waiting // 100))
    row = {"waiting": waiting, "failed": failed, "rss": speed.rss_mb(pid)}
    for name, way, size in (("down", b"D", 300), ("up", b"U", 100)):  # MB
        before, start = speed.cpu_ms(pid), time.monotonic()
        speed.exchange(proxy, target, way, size * speed.MB)
        row[name] = round(size / (time.monotonic() - start), 1)
        row[f"{name}_cpu"] = round((speed.cpu_ms(pid) - before) / size, 3)
    return row


async def main(kind, by_waiting=False, by_profile=False, by_held=False):
    import compat

    programs = {"xray": os.environ["XRAY"], "before": os.environ["BEFORE"], "after": os.environ["ZRAY"]}
    programs["before, again"] = programs["before"]
    programs |= {part: os.path.abspath(f"part-{part}") for part in PARTS}
    until, started = time.monotonic() + BUDGET, []
    ours, theirs = multiprocessing.Pipe()
    far = multiprocessing.Process(target=speed.far_end, args=(theirs,), daemon=True)
    far.start()
    target = ours.recv()
    with tempfile.TemporaryDirectory() as home:
        home = pathlib.Path(home)

        async def program(name, command, port):
            process = compat.Process(name, command, port, home)
            started.append(process)
            return await process.start()

        try:
            stand = await compat.Stand().start(home)
            port = compat.free_port()
            config = home / "server.json"
            config.write_text(json.dumps(compat.xray_server({kind: port}, stand) | {"log": {"loglevel": "warning"}}))
            await program("server", [programs["xray"], "run", "-c", config], port)
            links = home / "links"
            links.write_text(compat.share_link(kind, port, "chrome", stand) + "\n")
            print(json.dumps({"kind": kind, "cpus": os.cpu_count(), "turns": TURNS}), flush=True)
            for turn in range(TURNS):
                cases = HELD if by_held else (0, 1000) if by_profile else WAITING if by_waiting else list(VARIANTS)
                for variant in random.sample(cases, len(cases)):
                    if time.monotonic() > until:
                        print(json.dumps({"stopped": "out of time", "turn": turn}), flush=True)
                        return
                    listen = compat.free_port()
                    build, variant = variant
                    command = [programs[build], "run", "-links", links, "-listen", f"127.0.0.1:{listen}"]
                    row = {"build": build, "variant": variant, "turn": turn}
                    process = await program(f"client{listen}", command, listen)
                    try:
                        if by_held:
                            row |= await asyncio.to_thread(held, process.child.pid, listen, target, variant)
                        elif by_profile:
                            row |= await asyncio.to_thread(profile, process.child.pid, listen, target, variant)
                        elif by_waiting:
                            row |= await asyncio.to_thread(beside, process.child.pid, listen, target, variant)
                        else:
                            row |= await asyncio.to_thread(measure, process.child.pid, listen, target)
                    except (OSError, ValueError) as error:
                        row["error"] = f"{type(error).__name__}: {error}"[:200]
                    process.stop()
                    print(json.dumps(row), flush=True)
        finally:
            for process in started:
                process.stop()
            far.kill()


SHOWN = [("rss_added", "stays, MB above the start", 0), ("rss_stays", "stays, MB", 0),
         ("open_p50", "p50, ms", 0), ("open_p99", "p99, ms", 0),
         ("down_1", "1 down, MB/s", 1), ("down_8", "8 down, MB/s", 1), ("up_1", "1 up, MB/s", 1), ("up_8", "8 up, MB/s", 1),
         ("down_1_cpu", "1 down, s per GB", 0), ("up_1_cpu", "1 up, s per GB", 0),
         ("down_8_cpu", "8 down, s per GB", 0), ("up_8_cpu", "8 up, s per GB", 0)]


def table(name):
    """Medians with the spread, and the median's difference from both `as it is` together."""
    rows = [json.loads(line) for line in open(name, encoding="utf-8")]
    print(next(json.dumps(row) for row in rows if "kind" in row))
    rows = [row for row in rows if "variant" in row]
    print("| | " + " | ".join(VARIANTS) + " |\n|" + "---|" * (len(VARIANTS) + 1))
    for key, title, _ in SHOWN:
        usual = [row[key] for row in rows if row["variant"].startswith("as it is") and key in row]
        cells = []
        for variant in VARIANTS:
            values = [row[key] for row in rows if row["variant"] == variant and key in row]
            if not values or not usual:
                cells.append("none")
                continue
            change = (statistics.median(values) / statistics.median(usual) - 1) * 100
            cells.append(f"{statistics.median(values):.4g} ({min(values):.4g}..{max(values):.4g}, {len(values)}) {change:+.1f}%")
        print(f"| {title} | " + " | ".join(cells) + " |")
    print("\nfailed connections: " + ", ".join(f"{variant} {sum(row.get('failed', 0) for row in rows if row['variant'] == variant)}" for variant in VARIANTS))
    for row in rows:
        if "error" in row or row.get("errors"):
            print("error:", row["variant"], row["turn"], row.get("error") or row["errors"])


if __name__ == "__main__":
    if sys.argv[1] == "--table":
        table(sys.argv[2])
    else:
        asyncio.run(main(sys.argv[-1], "--waiting" in sys.argv, "--profile" in sys.argv, "--held" in sys.argv))
        sys.stdout.flush()
        os._exit(0)
