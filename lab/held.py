"""How long a client keeps connections that the application has closed.

    python3 -I lab/held.py [--count 20] [--seconds 360] KIND...

ZRAY and XRAY name the clients, the server is Xray 26.11.9 or --server. For every way an application may leave, a client of its
own gets `count` connections, one after another, each with one message, answered unless said otherwise; then its sockets are counted.

With --move: the connections are open together when the network changes under them (what was open stays silent, new
ones work), and the application leaves only then. With --states: which sockets stay, on which side and in which state.

With --answers: the application asks, closes its side, and the target answers later or slowly. What comes back?

With --both: the target closes its side too, before, after or together with the application. (In the ways above the
target never does so first: it closes only when the end of the application reaches it.) With --memory: what 200
connections cost while they are open and while only the client still holds them, --rounds times in one process: what grows
with every round is a leak, what stays after the first is memory the process uses again.
"""
import argparse
import asyncio
import copy
import collections
import errno
import json
import os
import pathlib
import resource
import shlex
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402
import soak  # noqa: E402

AT = (0, 1, 3, 5, 10, 20, 30, 40, 60, 120, 200, 290, 310, 330, 360)
WAYS = ("closed", "half, then closed", "torn with unread data", "closed, never answered")

BOTH = ("application, 0.5 s later the target", "target, 0.5 s later the application", "both at once",
        "target, network changed, application")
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


async def closing_target(reader, writer):
    """Answers 1000 bytes and closes after the time asked for in the first line."""
    try:
        delay = float(await reader.readline())
        writer.write(b"a" * 1000)
        await writer.drain()
        await asyncio.sleep(delay)
    except (OSError, ValueError):
        pass
    writer.close()


async def leave_both(way, port, target, relay, count):
    """All connections side by side, so that the last one leaves with the first."""
    async def connection():
        reader, writer, _ = await compat.socks(port, 1, target)
        delay = {"application": 1.5, "both": 1.0, "target": 0}[way.split()[0].strip(",")]
        writer.write(f"{delay}\n".encode())
        await reader.readexactly(1000)
        if way.startswith("target"):
            await reader.read()
        return writer

    writers = await asyncio.gather(*(connection() for _ in range(count)))
    await asyncio.sleep(1 if not way.startswith("target") else 0.5)
    if "network" in way:
        relay.move()
        await asyncio.sleep(0.5)
    for writer in writers:
        writer.close()


def is_udp(kind):
    return compat.is_hy2(kind) or kind == "tuic"


def memory(pid):
    text = pathlib.Path(f"/proc/{pid}/status").read_text()
    return int(text.split("VmRSS:")[1].split()[0])


async def trimmed(client, before):
    """KB above the start once glibc has given back all it can, and KB the program itself has not freed."""
    call = ["sudo", "gdb", "-p", str(client.child.pid), "-batch", "-ex", "call (int)malloc_trim(0)", "-ex", "call (void)malloc_stats()"]
    done = await asyncio.to_thread(subprocess.run, call, capture_output=True, text=True, timeout=60)
    if "$1 = " not in done.stdout:
        return f"failed: {done.stderr.strip()[-150:]}".replace("\n", " ").replace("|", "/")
    await asyncio.sleep(1)
    used = [line.split("=")[1] for line in client.log.read_text(errors="replace").splitlines() if line.startswith("in use bytes")]
    return f"{memory(client.child.pid) - before}, in use {int(used[-1]) // 1024 if used else '?'}"


async def cost(lab, server, kind, core, n, port, rounds, count, trims, ordinary):
    """KB and sockets above the start, round after round in one process: open, left by the application, 40 s later."""
    folder = lab.folder / f"cost-{kind}-{core}-{n}"
    folder.mkdir()
    is_one_arena = core == "zray" and n >= ordinary  # glibc gives threads heaps of their own: is it them that grow?
    if is_one_arena:
        script = folder / "zray"
        script.write_text(f'#!/bin/sh\nMALLOC_ARENA_MAX=1 exec {shlex.quote(str(lab.zray))} "$@"\n')
        script.chmod(0o755)
        lab = copy.copy(lab)
        lab.zray = script
    client = await compat.Cell(lab, core, server, kind, "chrome", True, port, folder).run_client("client")
    pid = client.child.pid
    try:
        for _ in range(3):
            await leave("closed", client.port, lab.stand)
        await asyncio.sleep(45)  # what the first ones held is gone, what the process needs once is there
        before = memory(pid), sockets(pid)
        rows = []
        for turn in range(1, rounds + 1):
            writers = []
            for _ in range(count):
                reader, writer, _ = await compat.socks(client.port, 1, lab.stand.echo_port)
                writer.write(b"x" * 1000)
                await reader.readexactly(1000)
                writers.append(writer)
            seen = [(memory(pid), sockets(pid))]
            for writer in writers:
                writer.close()
            for rest in (5, 35):
                await asyncio.sleep(rest)
                seen.append((memory(pid), sockets(pid)))
            rows.append(f"| {kind} | {core} | {f'{n + 1}, one arena' if is_one_arena else n + 1} | {turn} | {before[0]} | " + " | ".join(
                f"{kb - before[0]}, {held - before[1]}" for kb, held in seen) + f" {await trimmed(client, before[0]) if core == 'zray' and turn in trims else ''} |")
        return "\n".join(rows)
    finally:
        client.stop()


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
TOLD, TAKES = -1, -2
ANSWERS = [(1, 1, 0), (3, 1, 0), (10, 1, 0), (29, 1, 0), (31, 1, 0), (60, 1, 0), (0, 40, 1), (0, 14, 3), (0, 5, 10),
           (TOLD, 1, 0), (TOLD, 2, 0),  # these two wait for our end, the second says something first
           (TAKES, 0, "closes"), (TAKES, 0, "closes once told"), (TAKES, 0, "stays")]  # an upload that gets no answer; what the target does then
UPLOAD = 300_000
told = {}  # by a number of the connection: when the target heard of our end and what became of its answer
arrived = {}  # by a number of the upload: bytes at the target


async def slow_target(reader, writer):
    """Answers as asked in the first line, whether or not it is told that the question ended."""
    try:
        first, pieces, gap, *upload = map(int, (await reader.readline()).split())
        if first == TAKES:
            arrived[upload[0]] = 0
            while arrived[upload[0]] < UPLOAD and (data := await reader.read(65536)):
                arrived[upload[0]] += len(data)
            if gap == TOLD:
                await reader.read()
            else:
                await asyncio.sleep(gap)
            return writer.close()
        if first == TOLD:
            if pieces == 2:
                writer.write(b"a" * 1000)
            try:
                await reader.read()
                how = "our end"
            except OSError as error:
                how = type(error).__name__
            told[gap] = [asyncio.get_running_loop().time(), how]
            writer.write(b"a" * 1000)
            await asyncio.sleep(0.3)  # a server that has left refuses the answer by then
            is_refused = writer.transport.is_closing() or writer.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            told[gap].append("its answer refused" if is_refused else "its answer taken")
            return writer.close()
        else:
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
    is_upload, number = answer[0] == TAKES, len(arrived)
    if is_upload:
        arrived[number] = 0
        writer.write(f"{TAKES} 0 { {'closes': 0, 'closes once told': TOLD, 'stays': 90}[answer[2]]} {number}\n".encode() + b"u" * UPLOAD)
    elif answer[0] == TOLD:
        number = len(told)
        told[number] = ()
        writer.write(f"{TOLD} {answer[1]} {number}\n".encode())
    else:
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
    done = clock()
    if is_upload:
        return f"{arrived[number] // 1000} of {UPLOAD // 1000} KB, {end} at {done - start:.1f} s"
    note = ""
    if answer[0] == TOLD:
        await asyncio.sleep(1)
        at, *rest = told[number] or (None, "never told")
        note = f" (the target: {', '.join(rest)}" + (f", {at - start:.2f} s)" if at else ")")
    whole = "all" if count == answer[1] * 1000 else f"{count // 1000} of {answer[1]}"
    return f"{whole}, {end} at {done - start:.1f} s{note}"


async def answers(lab, server, kind, core, port, target):
    folder = lab.folder / f"{kind}-{core}"
    folder.mkdir()
    client = await compat.Cell(lab, core, server, kind, "chrome", True, port, folder).run_client("client")
    try:
        return f"| {kind} | {core} | " + " | ".join(await asyncio.gather(*(ask(client, target, x) for x in ANSWERS))) + " |"
    finally:
        client.stop()


async def refused(lab, server, kind, core, port, target, is_there, is_closed, times=5):
    """The same upload to a target that takes it all and closes, and to a port where nobody listens: can they be told apart?

    The application closes its side at once, or only when the answer has ended. Then the error may also come after its end."""
    folder = lab.folder / f"refused-{kind}-{core}-{is_there}-{is_closed}"
    folder.mkdir()
    relay = await soak.Relay(port).start()
    client = await compat.Cell(lab, core, server, kind, "chrome", True, relay.port, folder).run_client("client")
    seen = []
    try:
        for _ in range(times):
            number, before = len(arrived), relay.opened
            arrived[number] = 0
            end, start, took = "end", time.monotonic(), None
            try:
                reader, writer, _ = await compat.socks(client.port, 1, target if is_there else compat.free_port())
                try:
                    writer.write(f"{TAKES} 0 0 {number}\n".encode() + b"u" * UPLOAD)
                    await writer.drain()
                    if is_closed:
                        writer.write_eof()
                    await asyncio.wait_for(reader.read(), 45)
                    if not is_closed:
                        took = time.monotonic() - start
                        writer.write_eof()
                        await asyncio.sleep(5)  # the error comes after everything of ours has left
                        # The loop no longer reads after the end, so the socket itself is asked.
                        late = writer.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                        end = f"end, then {errno.errorcode[late]}" if late else "end, then nothing"
                finally:
                    writer.transport.abort()
            except (OSError, TimeoutError, asyncio.IncompleteReadError, compat.Failed) as error:
                end = type(error).__name__
            took = took or time.monotonic() - start
            await asyncio.sleep(0.5)
            wire = [f"{name} at {book[n] - start:.2f} s" for n in range(before + 1, relay.opened + 1)
                    for name, book in (("bytes", relay.heard), ("FIN", relay.ended), ("RST", relay.broken)) if n in book]
            seen.append(f"{arrived[number]} bytes, {end} at {took:.2f} s [{', '.join(wire)}]")
    finally:
        client.stop()
    return f"| {kind} | {core} | {'closes' if is_there else 'nobody listens'}{'' if is_closed else ', our side open'} | " + "<br>".join(seen) + " |"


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
    relay = await soak.Relay(port).start() if way in MOVED + PHASES + BOTH else None
    port = relay.port if relay else port
    client = await compat.Cell(lab, core, server, kind, "chrome", True, port, folder).run_client("client")
    try:
        before = sockets(client.child.pid)
        if way in BOTH:
            await asyncio.wait_for(leave_both(way, client.port, lab.closing_port, relay, options.count), 60)
        elif relay:
            await asyncio.wait_for(leave_moved(way, client.port, lab.stand, relay, options.count), 60)
        for _ in range(0 if relay else options.count):
            await asyncio.wait_for(leave(way, client.port, lab.stand), 20)
        seen, start, left = [], asyncio.get_running_loop().time(), time.monotonic()
        for at in AT:
            if at <= options.seconds:
                await asyncio.sleep(max(0, start + at - asyncio.get_running_loop().time()))
                seen.append(states(client.child.pid, client.port) if options.states else sockets(client.child.pid) - before)
        server = ""
        if way in BOTH:  # seconds counted as everywhere, from the application's end
            def told(moments):
                return f"{min(moments) - left:.2f}…{max(moments) - left:.2f}" if moments else "never"
            server = f" {told(list(relay.heard.values()))}; {len(relay.ended)} of {relay.opened} closed, {told(list(relay.ended.values()))} |"
        return f"| {kind} | {core} | {way} | " + " | ".join(map(str, seen)) + " |" + server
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
    parser.add_argument("--told", action="store_true", help="of --answers only the targets that wait for our end")
    parser.add_argument("--refused", action="store_true", help="an upload to a target that closes and to one that is not there")
    parser.add_argument("--bytes", type=int, default=UPLOAD, help="of an upload that gets no answer")
    parser.add_argument("--uploads", action="store_true", help="of --answers only the uploads that get none")
    parser.add_argument("--both", action="store_true")
    parser.add_argument("--memory", action="store_true")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--each", type=int, default=200, help="connections in a round of --memory")
    parser.add_argument("--long", action="store_true", help="only this client, one process as usual and two with one arena")
    parser.add_argument("--trim", type=int, action="append", default=[], metavar="ROUND",
                        help="after this round glibc gives back what it can (gdb, sudo): what is left is really held")
    parser.add_argument("--ours", action="store_true", help="without the other client")
    parser.add_argument("--server", default="xray-26.11.9", help="an id in servers.json")
    options = parser.parse_args()
    globals()["UPLOAD"] = options.bytes
    if options.uploads or options.told:
        options.answers = True
        ANSWERS[:] = [x for x in ANSWERS if x[0] == TAKES and options.uploads or x[0] == TOLD and options.told]
    most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(most, 65536), most))
    server = next(x for x in json.loads((compat.HERE / "servers.json").read_text()) if x["id"] == options.server)
    cache = pathlib.Path(os.path.expanduser("~/.cache/zray-compat"))
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="zray-held-") as folder:
        lab = compat.Lab(argparse.Namespace(idle=0, link=[]), pathlib.Path(folder))
        lab.stand = await compat.Stand().start(lab.folder)
        if any(map(compat.is_only_sing_box, options.kind)):
            lab.sing_box = compat.fetch(next(x for x in json.loads((compat.HERE / "servers.json").read_text()) if x["family"] == "sing-box"), cache)
        silent = await asyncio.start_server(mute, "127.0.0.1", 0)
        lab.stand.mute_port = silent.sockets[0].getsockname()[1]
        ports = {kind: compat.free_port() for kind in options.kind}
        path = lab.folder / "server.json"
        config, command = compat.FAMILIES[server["family"]]
        path.write_text(json.dumps(config(ports, lab.stand)))
        process = await compat.Process("server", command(compat.fetch(server, cache), path, lab.folder), next((port for kind, port in ports.items() if not is_udp(kind)), None), lab.folder).start()
        cores = {kind: ("zray",) if options.ours or kind.startswith("h2") else ("zray", "xray") for kind in options.kind}
        closing = await asyncio.start_server(closing_target, "127.0.0.1", 0)
        lab.closing_port = closing.sockets[0].getsockname()[1]
        if options.memory:
            print("KB of memory and sockets above the start; every round opens so many connections in the same process:", options.each, "\n")
            print("| link | client | process | round | at the start, KB | open | left 5 s ago | left 40 s ago | after malloc_trim: above the start, in use by the program |\n" + "|---" * 9 + "|")
            for kind, port in ports.items():
                print("\n".join(await asyncio.gather(*(cost(lab, server, kind, core, n, port, options.rounds, options.each, options.trim, 1 if options.long else 2) for core in cores[kind][:1 if options.long else 2] for n in range(3)))), flush=True)
            process.stop()
            return
        if options.refused:
            target = await asyncio.start_server(slow_target, "127.0.0.1", 0)
            rows = await asyncio.gather(*(refused(lab, server, kind, core, port, target.sockets[0].getsockname()[1], is_there, is_closed)
                                          for kind, port in ports.items() for core in cores[kind] for is_there in (True, False)
                                          for is_closed in (True, False)), return_exceptions=True)
            process.stop()
            print(f"{UPLOAD} bytes up, no answer; our side closed at once if nothing else is said. What reached the target, what the application sees, [the server's side of the connection].\n")
            print("| link | client | the target | five times |\n" + "|---" * 4 + "|")
            print("\n".join(x if isinstance(x, str) else f"failed: {x!r}" for x in rows))
            return
        if options.answers:
            target = await asyncio.start_server(slow_target, "127.0.0.1", 0)
            rows = await asyncio.gather(*(answers(lab, server, kind, core, port, target.sockets[0].getsockname()[1])
                                          for kind, port in ports.items() for core in cores[kind]), return_exceptions=True)
            process.stop()
            print("The application's side is closed at 0 s; the target sends pieces of 1000 bytes and closes.\n")
            print("| link | client | " + " | ".join(("once told of our end" if n == 1 else "a piece, the rest once told") if a == TOLD else f"300 KB up, the target {gap}" if a == TAKES else f"after {a} s" if n == 1 else f"{n}, one in {gap} s" for a, n, gap in ANSWERS) + " |")
            print("|---" * (2 + len(ANSWERS)) + "|")
            print("\n".join(x if isinstance(x, str) else f"failed: {x!r}" for x in rows))
            return
        rows = await asyncio.gather(*(one(lab, server, kind, core, way, port, options) for kind, port in ports.items() for core in cores[kind]
                                      for way in (BOTH if options.both else PHASES if options.move and options.states else MOVED if options.move else WAYS)), return_exceptions=True)
        process.stop()
    print(f"Sockets above the start, seconds after the last of {options.count} connections was left.\n")
    print("| link | client | the application | " + " | ".join(f"{at} s" for at in AT if at <= options.seconds) + " |"
          + (" the server: its last bytes; its end of TCP, s |" if options.both else ""))
    print("|---" * (3 + options.both + sum(at <= options.seconds for at in AT)) + "|")
    print("\n".join(x if isinstance(x, str) else f"failed: {x!r}" for x in rows))


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
