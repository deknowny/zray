"""How long a client keeps connections that the application has closed.

    python3 -I lab/held.py [--count 20] [--seconds 360] KIND...

ZRAY and XRAY name the clients, the server is Xray 26.11.9. For every way an application may leave, a client of its
own gets `count` connections, one after another, each with one message, answered unless said otherwise; then its sockets are counted.

With --move: the connections are open together when the network changes under them (what was open stays silent, new
ones work), and the application leaves only then. With --states: which sockets stay, on which side and in which state.

With --answers: the application asks, closes its side, and the target answers later or slowly. What comes back?
"""
import argparse
import asyncio
import collections
import json
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402
import soak  # noqa: E402

AT = (0, 1, 3, 5, 10, 20, 30, 40, 60, 120, 200, 290, 310, 330, 360)
WAYS = ("closed", "half, then closed", "torn with unread data", "closed, never answered")

MOVED = ("moved, closed", "moved, wrote, closed", "moved, half, then closed")
PHASES = ("moved, closed", "moved, never answered, closed", "moved, still opening, closed")
STATES = dict(zip(("01", "02", "03", "04", "05", "06", "07", "08", "09", "0A", "0B"),
                  "ESTABLISHED SYN_SENT SYN_RECV FIN_WAIT1 FIN_WAIT2 TIME_WAIT CLOSE CLOSE_WAIT LAST_ACK LISTEN CLOSING".split()))


def sockets(pid):
    count = 0
    for entry in os.scandir(f"/proc/{pid}/fd"):
        try:
            count += os.readlink(entry.path).startswith("socket:")
        except OSError:
            pass
    return count


def states(pid, listening):
    """Sockets the process holds: to the application or to the server, and the TCP state."""
    inodes, seen = set(), collections.Counter()
    for entry in os.scandir(f"/proc/{pid}/fd"):
        try:
            name = os.readlink(entry.path)
        except OSError:
            continue
        if name.startswith("socket:["):
            inodes.add(name[8:-1])
    for table in ("tcp", "tcp6"):
        for line in pathlib.Path(f"/proc/{pid}/net/{table}").read_text().splitlines()[1:]:
            field = line.split()
            if field[9] in inodes and STATES[field[3]] != "LISTEN":
                side = "application" if int(field[1].split(":")[1], 16) == listening else "server"
                seen[f"{side} {STATES[field[3]]}"] += 1
    return "; ".join(f"{n} {what}" for what, n in sorted(seen.items())) or "none"


async def mute(reader, writer):
    """A target that takes everything and says nothing."""
    try:
        while await reader.read(65536):
            pass
    except OSError:
        pass
    writer.close()


async def leave(way, port, stand):
    is_answered = "never" not in way
    reader, writer, _ = await compat.socks(port, 1, stand.echo_port if is_answered else stand.mute_port)
    writer.write(b"x" * 1000)
    if is_answered:
        await reader.readexactly(1000)
    else:
        await asyncio.sleep(0.2)
    if way == "half, then closed":
        writer.write_eof()
        await asyncio.sleep(0.2)
    writer.transport.abort() if way == "torn with unread data" else writer.close()


# Seconds before the first piece of the answer, pieces, seconds between them.
ANSWERS = [(1, 1, 0), (3, 1, 0), (10, 1, 0), (60, 1, 0), (0, 40, 1), (0, 14, 3), (0, 5, 10)]


async def slow_target(reader, writer):
    """Answers as asked in the first line, whether or not it is told that the question ended."""
    try:
        first, pieces, gap = map(int, (await reader.readline()).split())
        await asyncio.sleep(first)
        for n in range(pieces):
            await asyncio.sleep(gap if n else 0)
            writer.write(b"a" * 1000)
            await writer.drain()
    except OSError:
        pass
    writer.close()


async def ask(client, target, answer):
    clock = asyncio.get_running_loop().time
    reader, writer, _ = await compat.socks(client.port, 1, target)
    writer.write(" ".join(map(str, answer)).encode() + b"\n")
    await writer.drain()
    writer.write_eof()
    start, count = clock(), 0
    try:
        async with asyncio.timeout(75):
            while data := await reader.read(65536):
                count += len(data)
        end = "end"
    except TimeoutError:
        end = "no end"
    except OSError as error:
        end = type(error).__name__
    writer.close()
    whole = "all" if count == answer[1] * 1000 else f"{count // 1000} of {answer[1]}"
    return f"{whole}, {end} at {clock() - start:.1f} s"


async def answers(lab, server, kind, core, port, target):
    folder = lab.folder / f"{kind}-{core}"
    folder.mkdir()
    client = await compat.Cell(lab, core, server, kind, "chrome", True, port, folder).run_client("client")
    try:
        return f"| {kind} | {core} | " + " | ".join(await asyncio.gather(*(ask(client, target, x) for x in ANSWERS))) + " |"
    finally:
        client.stop()


async def leave_moved(way, port, stand, relay, count):
    opened = []
    if "opening" in way:
        for _ in range(count):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"\x05\x01\x00")
            await reader.readexactly(2)
            opened.append(writer)
        for writer in opened:
            writer.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + stand.echo_port.to_bytes(2, "big") + b"x" * 1000)
        await asyncio.sleep(relay.delay)  # sooner than anything can come back from the server
    else:
        for _ in range(count):
            reader, writer, _ = await compat.socks(port, 1, stand.mute_port if "never" in way else stand.echo_port)
            writer.write(b"x" * 1000)
            if "never" in way:
                await asyncio.sleep(0.2)
            else:
                await reader.readexactly(1000)
            opened.append(writer)
    relay.move()
    await asyncio.sleep(0.5)
    for writer in opened:
        if "wrote" in way:
            writer.write(b"x" * 1000)
        if "half" in way:
            writer.write_eof()
    await asyncio.sleep(0.5)
    for writer in opened:
        writer.close()


async def one(lab, server, kind, core, way, port, options):
    folder = lab.folder / f"{kind}-{core}-{way.replace(', ', '-').replace(' ', '-')}"
    folder.mkdir()
    relay = await soak.Relay(port).start() if way in MOVED + PHASES else None
    port = relay.port if relay else port
    client = await compat.Cell(lab, core, server, kind, "chrome", True, port, folder).run_client("client")
    try:
        before = sockets(client.child.pid)
        if relay:
            await asyncio.wait_for(leave_moved(way, client.port, lab.stand, relay, options.count), 60)
        for _ in range(0 if relay else options.count):
            await asyncio.wait_for(leave(way, client.port, lab.stand), 20)
        seen, start = [], asyncio.get_running_loop().time()
        for at in AT:
            if at <= options.seconds:
                await asyncio.sleep(max(0, start + at - asyncio.get_running_loop().time()))
                seen.append(states(client.child.pid, client.port) if options.states else sockets(client.child.pid) - before)
        return f"| {kind} | {core} | {way} | " + " | ".join(map(str, seen)) + " |"
    finally:
        client.stop()


async def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", nargs="+")
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument("--seconds", type=int, default=360)
    parser.add_argument("--move", action="store_true")
    parser.add_argument("--states", action="store_true")
    parser.add_argument("--answers", action="store_true")
    options = parser.parse_args()
    server = next(x for x in json.loads((compat.HERE / "servers.json").read_text()) if x["id"] == "xray-26.11.9")
    cache = pathlib.Path(os.path.expanduser("~/.cache/zray-compat"))
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="zray-held-") as folder:
        lab = compat.Lab(argparse.Namespace(idle=0, link=[]), pathlib.Path(folder))
        lab.stand = await compat.Stand().start(lab.folder)
        silent = await asyncio.start_server(mute, "127.0.0.1", 0)
        lab.stand.mute_port = silent.sockets[0].getsockname()[1]
        ports = {kind: compat.free_port() for kind in options.kind}
        path = lab.folder / "server.json"
        path.write_text(json.dumps(compat.xray_server(ports, lab.stand)))
        process = await compat.Process("server", [compat.fetch(server, cache), "run", "-c", path], next(iter(ports.values())), lab.folder).start()
        if options.answers:
            target = await asyncio.start_server(slow_target, "127.0.0.1", 0)
            rows = await asyncio.gather(*(answers(lab, server, kind, core, port, target.sockets[0].getsockname()[1])
                                          for kind, port in ports.items() for core in ("zray", "xray")), return_exceptions=True)
            process.stop()
            print("The application's side is closed at 0 s; the target sends pieces of 1000 bytes and closes.\n")
            print("| link | client | " + " | ".join(f"after {a} s" if n == 1 else f"{n}, one in {gap} s" for a, n, gap in ANSWERS) + " |")
            print("|---" * (2 + len(ANSWERS)) + "|")
            print("\n".join(x if isinstance(x, str) else f"failed: {x!r}" for x in rows))
            return
        rows = await asyncio.gather(*(one(lab, server, kind, core, way, port, options) for kind, port in ports.items() for core in ("zray", "xray")
                                      for way in (PHASES if options.move and options.states else MOVED if options.move else WAYS)), return_exceptions=True)
        process.stop()
    print(f"Sockets above the start, seconds after the last of {options.count} connections was left.\n")
    print("| link | client | the application | " + " | ".join(f"{at} s" for at in AT if at <= options.seconds) + " |")
    print("|---" * (3 + sum(at <= options.seconds for at in AT)) + "|")
    print("\n".join(x if isinstance(x, str) else f"failed: {x!r}" for x in rows))


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
