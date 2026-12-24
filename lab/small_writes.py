"""How long an application waits for an answer to a short upload on a slow line, before a change and after it.

    XRAY=... BEFORE=... ZRAY=... sudo -E python3 -I lab/small_writes.py KIND... > rows.jsonl
    python3 -I lab/small_writes.py --table rows.jsonl...

Up and down are lines of RATE Mbit/s with half of TRIP ms each. A turn is a new process of every build with one
connection, in a random order; `before` runs under two names, and their difference is the noise. On the connection
every case comes REPEATS times, in the same random order for every build of a turn: its writes leave one right after
another, and the far end says one byte when it has them all. XRAY is only the server here.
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
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import speed  # noqa: E402

CASES = {str(size): [size] for size in (1, 100, 1_400, 16_000, 16_384, 20_000)}
CASES |= {"100+16000": [100, 16_000], "10x3000": [3_000] * 10}
BUILDS = ("before", "before, again", "after")
RATE, TRIP = int(os.environ.get("RATE", "8")), int(os.environ.get("TRIP", "50"))
TURNS, REPEATS = int(os.environ.get("TURNS", "20")), int(os.environ.get("REPEATS", "5"))
BUDGET = float(os.environ.get("BUDGET", "2400"))


def far_end(pipe):
    """Learns from the first line what will come, then says a byte after each of the sizes."""
    listener = socket.create_server(("127.0.0.1", 0), backlog=64)
    pipe.send(listener.getsockname()[1])
    while True:
        sock, _ = listener.accept()
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with sock:
            try:
                line = b""
                while not line.endswith(b"\n"):
                    line += speed.exactly(sock, 1)
                sock.sendall(b"k")
                for size in json.loads(line):
                    speed.exactly(sock, size)
                    sock.sendall(b"k")
                sock.recv(1)
            except OSError:
                pass


def slow_line(port):
    run = lambda *words: subprocess.run([str(word) for word in words], check=True, capture_output=True)  # noqa: E731
    run("ip", "link", "set", "lo", "mtu", 1500)
    run("ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off")
    subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)
    run("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", 3, "priomap", *[2] * 16)
    for band, end in ((1, "dport"), (2, "sport")):
        run("tc", "qdisc", "add", "dev", "lo", "parent", f"1:{band}", "netem", "delay", f"{TRIP / 2}ms",
            "rate", f"{RATE}mbit", "limit", 1000)
        run("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", 1, "u32", "match", "ip",
            "protocol", 6, "0xff", "match", "ip", end, port, "0xffff", "flowid", f"1:{band}")


def talk(proxy, target, order):
    took = {name: [] for name in CASES}
    with socket.create_connection(("127.0.0.1", proxy), timeout=speed.PATIENCE) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(b"\x05\x01\x00")
        speed.exactly(sock, 2)
        sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target.to_bytes(2, "big"))
        if (code := speed.exactly(sock, 10)[1]):
            raise OSError(f"socks {code}")
        sock.sendall(json.dumps([sum(CASES[name]) for name in order]).encode() + b"\n")
        speed.exactly(sock, 1)
        for name in order:
            parts = [os.urandom(size) for size in CASES[name]]
            time.sleep(0.02)
            start = time.monotonic()
            for part in parts:
                sock.sendall(part)
            speed.exactly(sock, 1)
            took[name].append(round((time.monotonic() - start) * 1000, 2))
    return took


async def measure(kind):
    import compat

    programs = {"before": os.environ["BEFORE"], "before, again": os.environ["BEFORE"], "after": os.environ["ZRAY"]}
    until, started = time.monotonic() + BUDGET, []
    ours, theirs = multiprocessing.Pipe()
    far = multiprocessing.Process(target=far_end, args=(theirs,), daemon=True)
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
            await program("server", [os.environ["XRAY"], "run", "-c", config], port)
            links = home / "links"
            links.write_text(compat.share_link(kind, port, "chrome", stand) + "\n")
            slow_line(port)
            for turn in range(TURNS):
                order = random.sample(list(CASES) * REPEATS, len(CASES) * REPEATS)
                for build in random.sample(BUILDS, len(BUILDS)):
                    if time.monotonic() > until:
                        print(json.dumps({"stopped": "out of time", "turn": turn}), flush=True)
                        return
                    listen = compat.free_port()
                    command = [programs[build], "run", "-links", links, "-listen", f"127.0.0.1:{listen}"]
                    row = {"kind": kind, "build": build, "turn": turn}
                    process = await program(f"client{listen}", command, listen)
                    try:
                        row["ms"] = await asyncio.to_thread(talk, listen, target, order)
                    except (OSError, ValueError) as error:
                        row["error"] = f"{type(error).__name__}: {error}"[:200]
                    process.stop()
                    print(json.dumps(row), flush=True)
        finally:
            for process in started:
                process.stop()
            far.kill()


def table(names):
    """Median and 95 % of every wait; the difference by turns with its bootstrapped 95 % interval."""
    rows = [json.loads(line) for name in names for line in open(name, encoding="utf-8")]
    print("errors:", sum("error" in row for row in rows), "stopped:", sum("stopped" in row for row in rows))
    rolls = random.Random(1)
    for kind in dict.fromkeys(row["kind"] for row in rows if "ms" in row):
        print(f"\n{kind}\n| writes | before, ms (95 %) | after, ms (95 %) | after - before | before - before |\n|" + "---|" * 5)
        turns, place = [], None
        for row in rows:
            if row.get("kind") == kind and "ms" in row:
                if place != row["turn"]:
                    turns.append({})
                    place = row["turn"]
                turns[-1][row["build"]] = row["ms"]
        turns = [turn for turn in turns if len(turn) == len(BUILDS)]
        for case in CASES:
            waits = {build: sorted(wait for turn in turns for wait in turn[build][case]) for build in BUILDS}
            both = sorted(waits["before"] + waits["before, again"])

            def shown(some):
                return f"{statistics.median(some):.1f} ({some[int(len(some) * 0.95)]:.1f})"

            def apart(one, others):
                by_turn = [statistics.median(turn[one][case]) - statistics.median(sum((turn[o][case] for o in others), []))
                           for turn in turns]
                again = sorted(statistics.median(rolls.choices(by_turn, k=len(by_turn))) for _ in range(2000))
                return f"{statistics.median(by_turn):+.2f} [{again[50]:+.2f}..{again[1949]:+.2f}]"

            print(f"| {case} | {shown(both)} | {shown(waits['after'])} | {apart('after', BUILDS[:2])} | "
                  f"{apart('before, again', BUILDS[:1])} |")


if __name__ == "__main__":
    if sys.argv[1] == "--table":
        table(sys.argv[2:])
    else:
        for one in sys.argv[1:]:
            asyncio.run(measure(one))
