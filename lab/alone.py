"""One request into a shared connection that died silently, and nobody asks for anything else.

    python3 -I lab/alone.py [--times 5] [--wait 90] KIND...

ZRAY names the client, XRAY the server's program (and with --reference the other client). An application downloads,
fast and then slowly; the connection goes silent for good, the client is not told, new connections work. Then one new request:
its first bytes are a real ClientHello, which a client may repeat, or an open GET, which it must not. On a usual
network and on one of 12 KB/s. How long until the answer or the error, how many times did the request reach the
target, how many connections were opened after the silence?
"""
import argparse
import asyncio
import json
import os
import pathlib
import ssl
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402
import soak  # noqa: E402

FAST, SLOW = 200_000, 40_000  # bytes at once at the start of the download
SLOWLY = 12_000  # bytes a second


def client_hello():
    context = ssl.create_default_context()
    out = ssl.MemoryBIO()
    try:
        context.wrap_bio(ssl.MemoryBIO(), out, server_hostname="www.example.com").do_handshake()
    except ssl.SSLWantReadError:
        return out.read()


async def one(lab, server, kind, core, first, rate, n, port, wait):
    folder = lab.folder / f"{kind}-{core}-{first}-{rate}-{n}"
    folder.mkdir()
    relay = await soak.Relay(port).start()
    relay.rate = rate
    arrived = 0

    async def download(reader, writer):
        try:
            writer.write(b"d" * (SLOW if rate else FAST))
            while True:
                await asyncio.sleep(0.1)
                writer.write(b"d" * 200)
                await writer.drain()
        except OSError:
            writer.close()

    async def target(reader, writer):
        nonlocal arrived
        try:
            if await reader.read(65536):
                arrived += 1
                writer.write(b"a" * 100)
                await writer.drain()
                await reader.read()
        except OSError:
            pass
        writer.close()

    here = [await asyncio.start_server(x, "127.0.0.1", 0) for x in (download, target)]
    download_port, target_port = (x.sockets[0].getsockname()[1] for x in here)
    client = await compat.Cell(lab, core, server, kind, "chrome", True, relay.port, folder).run_client("client")
    clock = asyncio.get_running_loop().time
    writers = []
    try:
        reader, writer, _ = await compat.socks(client.port, 1, download_port)
        writers.append(writer)
        await asyncio.wait_for(reader.readexactly(SLOW if rate else FAST), 60)
        await asyncio.sleep(2)
        opened = relay.opened
        relay.move()
        start = clock()
        try:
            async with asyncio.timeout(wait):
                reader, writer, _ = await compat.socks(client.port, 1, target_port)
                writers.append(writer)
                writer.write(client_hello() if first == "ClientHello" else b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
                await reader.readexactly(100)
            how = "answer"
        except TimeoutError:
            how = "nothing"
        except (OSError, asyncio.IncompleteReadError, compat.Failed) as error:
            how = type(error).__name__
        took = clock() - start
        await asyncio.sleep(3)  # a second copy may come later than the answer
        return kind, core, first, rate, f"{how} {took:.1f} s", arrived, relay.opened - opened
    finally:
        for writer in writers:
            writer.close()
        client.stop()
        for x in here:
            x.close()


async def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", nargs="+")
    parser.add_argument("--times", type=int, default=5)
    parser.add_argument("--wait", type=int, default=90)
    parser.add_argument("--reference", action="store_true", help="the other client too; not for public runs")
    options = parser.parse_args()
    server = next(x for x in json.loads((compat.HERE / "servers.json").read_text()) if x["id"] == "xray-26.11.9")
    cache = pathlib.Path(os.path.expanduser("~/.cache/zray-compat"))
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="zray-alone-") as folder:
        lab = compat.Lab(argparse.Namespace(idle=0, link=[]), pathlib.Path(folder))
        lab.stand = await compat.Stand().start(lab.folder)
        ports = {kind: compat.free_port() for kind in options.kind}
        path = lab.folder / "server.json"
        path.write_text(json.dumps(compat.xray_server(ports, lab.stand)))
        process = await compat.Process("server", [compat.fetch(server, cache), "run", "-c", path], next(iter(ports.values())), lab.folder).start()
        rows = await asyncio.gather(*(one(lab, server, kind, core, first, rate, n, port, options.wait) for kind, port in ports.items()
                                      for core in ("zray", *(["xray"] if options.reference else [])) for first in ("ClientHello", "GET")
                                      for rate in (None, SLOWLY) for n in range(options.times)), return_exceptions=True)
        process.stop()
    print("| link | client | first bytes | network | the application gets | reached the target | connections opened after the silence |\n" + "|---" * 7 + "|")
    good = [x for x in rows if not isinstance(x, BaseException)]
    for key in dict.fromkeys(x[:4] for x in good):
        same = [x for x in good if x[:4] == key]
        print(f"| {key[0]} | {key[1]} | {key[2]} | {'12 KB/s' if key[3] else 'usual'} | " + " | ".join(", ".join(str(x[at]) for x in same) for at in (4, 5, 6)) + " |")
    for error in (x for x in rows if isinstance(x, BaseException)):
        print(f"failed: {error!r}")
    return len(good) < len(rows)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
