"""Does a server mind a gRPC client that checks a silent connection every 10 s?

    python3 -I lab/pings.py [--seconds 600] [--server ID]...

The documentation of gRPC lets a server close a connection whose PINGs come more often than once in 5 minutes. XRAY
is the client here: as usual, and told to check its connections every 10 s. Three applications have had an answer and
then say nothing; does the connection live, and do the applications still get an answer after the silence?
"""
import argparse
import asyncio
import json
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402
import dead  # noqa: E402
import soak  # noqa: E402

FAMILIES = ("xray", "sing-box", "mihomo", "v2ray")


async def one(lab, server, kind, core, port, seconds):
    folder = lab.folder / f"{server['id']}-{kind}-{core}"
    folder.mkdir()
    relay = await soak.Relay(port).start()
    client = await compat.Cell(lab, core, server, kind, "chrome", True, relay.port, folder).run_client("client")
    clock = asyncio.get_running_loop().time
    try:
        streams = []
        for _ in range(3):
            reader, writer, _ = await compat.socks(client.port, 1, lab.stand.echo_port)
            writer.write(b"x" * 100)
            await asyncio.wait_for(reader.readexactly(100), 30)
            streams.append((reader, writer))
        await asyncio.sleep(3)
        opened, start, words, last = relay.opened, clock(), 0, dict(relay.heard)

        async def count():
            nonlocal words, last
            while True:
                await asyncio.sleep(1)
                words, last = words + (relay.heard != last), dict(relay.heard)

        counting = asyncio.create_task(count())
        ends = await asyncio.gather(*(dead.until_the_end(reader, clock, start, seconds) for reader, _ in streams))
        counting.cancel()
        answers = 0
        for (reader, writer), (at, _) in zip(streams, ends):
            if at is None:
                try:
                    writer.write(b"y" * 100)
                    await asyncio.wait_for(reader.readexactly(100), 30)
                    answers += 1
                except (OSError, TimeoutError, asyncio.IncompleteReadError):
                    pass
        cut = ", ".join(f"{at} s {how}" for at, how in ends if at is not None)
        return f"| {server['id']} | {kind} | {'every 10 s' if core == 'xray-alive' else 'none'} | {words} | {cut or 'none'} | {answers} of 3 | {relay.opened - opened} |"
    finally:
        client.stop()


async def against(lab, server, cache, seconds):
    config, command = compat.FAMILIES[server["family"]]
    kinds = compat.KINDS.get(server["family"])
    ports = {kind: compat.free_port() for kind in ("grpc-tls", "grpc-reality") if kinds is None or kind in kinds}
    folder = lab.folder / server["id"]
    folder.mkdir()
    path = folder / "server.json"
    path.write_text(json.dumps(config(ports, lab.stand)))
    process = await compat.Process("server", command(await asyncio.to_thread(compat.fetch, server, cache), path, folder), next(iter(ports.values())), folder).start()
    try:
        rows = await asyncio.gather(*(one(lab, server, kind, core, port, seconds) for kind, port in ports.items() for core in ("xray-alive", "xray")), return_exceptions=True)
        return [x if isinstance(x, str) else f"| {server['id']} | failed: {x!r} |" for x in rows]
    finally:
        process.stop()


async def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--server", action="append", help="an id in servers.json")
    options = parser.parse_args()
    servers = [x for x in json.loads((compat.HERE / "servers.json").read_text()) if x["family"] in FAMILIES and x["id"] in (options.server or [x["id"]])]
    cache = pathlib.Path(os.path.expanduser("~/.cache/zray-compat"))
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="zray-pings-") as folder:
        lab = compat.Lab(argparse.Namespace(idle=0, link=[]), pathlib.Path(folder))
        lab.stand = await compat.Stand().start(lab.folder)
        rows = await asyncio.gather(*(against(lab, server, cache, options.seconds) for server in servers), return_exceptions=True)
    print(f"{options.seconds} s of silence on a live gRPC connection.\n")
    print("| server | link | checks | seconds in which the server said something | applications cut off | answers after the silence | new connections |\n" + "|---" * 7 + "|")
    for server, result in zip(servers, rows):
        print("\n".join(result) if isinstance(result, list) else f"| {server['id']} | failed: {result!r} |")


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
