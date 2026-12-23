"""The network died for good under a shared connection: how long do the requests on it hang?

    python3 -I lab/dead.py [--times 3] [--seconds 360] [--loading] KIND...

ZRAY and XRAY name the clients (`xray-alive` checks its connections every 10 s), the server is Xray 26.11.9. Ten applications have had an answer; five of them ask again and
at that moment the connection goes silent for ever, while new ones work and the address stays. How many seconds until each
application learns of it, when nobody else asks for anything and when another application makes a request every 5 s?
With --loading also one application only, which was downloading when the silence came? Every connection the client had goes silent.
"""
import argparse
import asyncio
import json
import os
import pathlib
import statistics
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402
import soak  # noqa: E402


async def until_the_end(reader, clock, start, limit):
    try:
        async with asyncio.timeout(limit):
            while await reader.read(65536):
                pass
        return round(clock() - start, 1), "end"
    except TimeoutError:
        return None, "hangs"
    except OSError as error:
        return round(clock() - start, 1), type(error).__name__


async def drip(reader, writer):
    """A download without an end: 25 KB a second."""
    try:
        while True:
            writer.write(b"d" * 500)
            await writer.drain()
            await asyncio.sleep(0.02)
    except OSError:
        writer.close()


async def one(lab, server, kind, core, busy, n, port, seconds):
    folder = lab.folder / f"{kind}-{core}-{busy}-{n}"
    folder.mkdir()
    relay = await soak.Relay(port).start()
    client = await compat.Cell(lab, core, server, kind, "chrome", True, relay.port, folder).run_client("client")
    clock = asyncio.get_running_loop().time
    fresh = []
    try:
        streams = []
        if busy == "loading":
            reader, writer, _ = await compat.socks(client.port, 1, lab.drip_port)
            await reader.readexactly(50_000)
            streams.append((reader, writer))
        for _ in range(0 if streams else 10):
            reader, writer, _ = await compat.socks(client.port, 1, lab.stand.echo_port)
            writer.write(b"x" * 100)
            await reader.readexactly(100)
            streams.append((reader, writer))
        for _, writer in streams[:5]:
            writer.write(b"y" * 100)
        had, before = sum(not x.is_closing() for x in relay.writers) // 2, relay.opened  # two writers to a connection
        relay.move()
        start = clock()

        async def other():
            began = clock()
            writer = None
            try:
                async with asyncio.timeout(30):
                    reader, writer, _ = await compat.socks(client.port, 1, lab.stand.echo_port)
                    writer.write(b"z" * 100)
                    await reader.readexactly(100)
                fresh.append((round(began - start), round(clock() - began, 1)))
            except (OSError, TimeoutError, asyncio.IncompleteReadError, compat.Failed) as error:
                fresh.append((round(began - start), f"{type(error).__name__} {clock() - began:.0f}"))
            finally:
                if writer:
                    writer.close()

        async def others():  # none waits for another
            async with asyncio.TaskGroup() as group:
                while True:
                    group.create_task(other())
                    await asyncio.sleep(5)

        asking = asyncio.create_task(others()) if busy else None
        ends = await asyncio.gather(*(until_the_end(reader, clock, start, seconds) for reader, _ in streams))
        if asking:
            asking.cancel()
        for _, writer in streams:
            writer.close()
        return kind, core, busy, ends[:5], ends[5:], sorted(fresh, key=lambda x: x[0]), had, relay.opened - before
    finally:
        client.stop()


def told(ends):
    seconds = [at for at, _ in ends if at is not None]
    hang = sum(at is None for at, _ in ends)
    text = f"{min(seconds)}–{max(seconds)}, median {statistics.median(seconds)}" if seconds else ""
    return "; ".join(x for x in (text, f"{hang} of {len(ends)} hang" if hang else "") if x)


async def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", nargs="+")
    parser.add_argument("--times", type=int, default=3)
    parser.add_argument("--seconds", type=int, default=360)
    parser.add_argument("--loading", action="store_true", help="also one application only, downloading")
    options = parser.parse_args()
    server = next(x for x in json.loads((compat.HERE / "servers.json").read_text()) if x["id"] == "xray-26.11.9")
    cache = pathlib.Path(os.path.expanduser("~/.cache/zray-compat"))
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="zray-dead-") as folder:
        lab = compat.Lab(argparse.Namespace(idle=0, link=[]), pathlib.Path(folder))
        lab.stand = await compat.Stand().start(lab.folder)
        dripping = await asyncio.start_server(drip, "127.0.0.1", 0)
        lab.drip_port = dripping.sockets[0].getsockname()[1]
        ports = {kind: compat.free_port() for kind in options.kind}
        path = lab.folder / "server.json"
        path.write_text(json.dumps(compat.xray_server(ports, lab.stand)))
        process = await compat.Process("server", [compat.fetch(server, cache), "run", "-c", path], next(iter(ports.values())), lab.folder).start()
        rows = await asyncio.gather(*(one(lab, server, kind, core, busy, n, port, options.seconds) for kind, port in ports.items()
                                      for core in ("zray", "xray", "xray-alive") for busy in (False, True, *(["loading"] if options.loading else [])) for n in range(options.times)), return_exceptions=True)
        process.stop()
    print(f"Seconds until the application learns; {options.times} clients in every row.\n")
    print("| link | client | applications before, new requests | connections that went silent, opened after | asked before the silence | said nothing | new requests of the first client: second of the start: seconds to the answer | slowest answer | new without an answer |")
    print("|---" * 9 + "|")
    for error in (x for x in rows if isinstance(x, BaseException)):
        print(f"failed: {error!r}")
    rows = [x for x in rows if not isinstance(x, BaseException)]
    for key in dict.fromkeys(x[:3] for x in rows):
        same = [x for x in rows if x[:3] == key]
        asked, idle, fresh = ([y for x in same for y in x[n]] for n in (3, 4, 5))
        took = [x[1] for x in fresh if not isinstance(x[1], str)]
        first = "; ".join(f"{at}: {what}" for at, what in same[0][5][:14])
        asks = {False: "10, none", True: "10, every 5 s", "loading": "1 downloading, every 5 s"}[key[2]]
        connections = ", ".join(f"{x[6]}+{x[7]}" for x in same)
        news = f"{first} | {max(took, default='')} | {sum(isinstance(x[1], str) for x in fresh)} of {len(fresh)}" if key[2] else " |  | "
        print(f"| {key[0]} | {key[1]} | {asks} | {connections} | {told(asked)} | {told(idle)} | {news} |")


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
