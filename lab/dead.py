"""The network died for good under a shared connection: how long do the requests on it hang?

    python3 -I lab/dead.py [--times 3] [--seconds 200] KIND...

ZRAY and XRAY name the clients, the server is Xray 26.11.9. Ten applications have had an answer; five of them ask again and
at that moment the connection goes silent for ever, while new ones work and the address stays. How many seconds until each
application learns of it, when nobody else asks for anything and when another application makes a request every 5 s?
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


async def one(lab, server, kind, core, busy, n, port, seconds):
    folder = lab.folder / f"{kind}-{core}-{busy}-{n}"
    folder.mkdir()
    relay = await soak.Relay(port).start()
    client = await compat.Cell(lab, core, server, kind, "chrome", True, relay.port, folder).run_client("client")
    clock = asyncio.get_running_loop().time
    fresh = []
    try:
        streams = []
        for _ in range(10):
            reader, writer, _ = await compat.socks(client.port, 1, lab.stand.echo_port)
            writer.write(b"x" * 100)
            await reader.readexactly(100)
            streams.append((reader, writer))
        for _, writer in streams[:5]:
            writer.write(b"y" * 100)
        relay.move()
        start = clock()

        async def others():
            while True:
                began = clock()
                writer = None
                try:
                    async with asyncio.timeout(30):
                        reader, writer, _ = await compat.socks(client.port, 1, lab.stand.echo_port)
                        writer.write(b"z" * 100)
                        await reader.readexactly(100)
                    fresh.append((round(began - start, 1), round(clock() - began, 1)))
                except (OSError, TimeoutError, asyncio.IncompleteReadError, compat.Failed):
                    fresh.append((round(began - start, 1), None))
                finally:
                    if writer:
                        writer.close()
                await asyncio.sleep(max(0, began + 5 - clock()))

        asking = asyncio.create_task(others()) if busy else None
        ends = await asyncio.gather(*(until_the_end(reader, clock, start, seconds) for reader, _ in streams))
        if asking:
            asking.cancel()
        for _, writer in streams:
            writer.close()
        return kind, core, busy, ends[:5], ends[5:], fresh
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
    parser.add_argument("--seconds", type=int, default=200)
    options = parser.parse_args()
    server = next(x for x in json.loads((compat.HERE / "servers.json").read_text()) if x["id"] == "xray-26.11.9")
    cache = pathlib.Path(os.path.expanduser("~/.cache/zray-compat"))
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="zray-dead-") as folder:
        lab = compat.Lab(argparse.Namespace(idle=0, link=[]), pathlib.Path(folder))
        lab.stand = await compat.Stand().start(lab.folder)
        ports = {kind: compat.free_port() for kind in options.kind}
        path = lab.folder / "server.json"
        path.write_text(json.dumps(compat.xray_server(ports, lab.stand)))
        process = await compat.Process("server", [compat.fetch(server, cache), "run", "-c", path], next(iter(ports.values())), lab.folder).start()
        rows = await asyncio.gather(*(one(lab, server, kind, core, busy, n, port, options.seconds) for kind, port in ports.items()
                                      for core in ("zray", "xray") for busy in (False, True) for n in range(options.times)), return_exceptions=True)
        process.stop()
    print(f"Seconds until the application learns; {options.times} clients in every row.\n")
    print("| link | client | new requests | asked before the silence | said nothing | first new request, s | slowest new | new without an answer |")
    print("|---" * 8 + "|")
    for error in (x for x in rows if isinstance(x, BaseException)):
        print(f"failed: {error!r}")
    rows = [x for x in rows if not isinstance(x, BaseException)]
    for key in dict.fromkeys(x[:3] for x in rows):
        same = [x for x in rows if x[:3] == key]
        asked, idle, fresh = ([y for x in same for y in x[n]] for n in (3, 4, 5))
        took = [x[1] for x in fresh if x[1] is not None]
        first = ", ".join(str(x[5][0][1]) for x in same if x[5])
        print(f"| {key[0]} | {key[1]} | {'every 5 s' if key[2] else 'none'} | {told(asked)} | {told(idle)} | {first} | {max(took, default='')} "
              f"| {sum(x[1] is None for x in fresh)} of {len(fresh)} |" if key[2] else
              f"| {key[0]} | {key[1]} | none | {told(asked)} | {told(idle)} |  |  |  |")


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
