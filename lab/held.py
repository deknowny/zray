"""How long a client keeps connections that the application has closed.

    python3 -I lab/held.py [--count 20] [--seconds 330] KIND...

ZRAY and XRAY name the clients, the server is Xray 26.11.9. For every way an application may leave, a client of its
own gets `count` connections, one after another, each with one answered message; then its sockets are counted.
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

AT = (0, 1, 3, 5, 10, 30, 60, 120, 200, 290, 310, 330)


def sockets(pid):
    count = 0
    for entry in os.scandir(f"/proc/{pid}/fd"):
        try:
            count += os.readlink(entry.path).startswith("socket:")
        except OSError:
            pass
    return count


async def leave(way, port, stand):
    reader, writer, _ = await compat.socks(port, 1, stand.echo_port)
    writer.write(b"x" * 1000)
    await reader.readexactly(1000)
    if way == "half, then closed":
        writer.write_eof()
        await asyncio.sleep(0.2)
    writer.transport.abort() if way == "torn with unread data" else writer.close()


async def one(lab, server, kind, core, way, port, options):
    folder = lab.folder / f"{kind}-{core}-{way.split(',')[0].replace(' ', '-')}"
    folder.mkdir()
    client = await compat.Cell(lab, core, server, kind, "chrome", True, port, folder).run_client("client")
    try:
        before = sockets(client.child.pid)
        for _ in range(options.count):
            await asyncio.wait_for(leave(way, client.port, lab.stand), 20)
        seen, start = [], asyncio.get_running_loop().time()
        for at in AT:
            if at <= options.seconds:
                await asyncio.sleep(max(0, start + at - asyncio.get_running_loop().time()))
                seen.append(sockets(client.child.pid) - before)
        return f"| {kind} | {core} | {way} | " + " | ".join(map(str, seen)) + " |"
    finally:
        client.stop()


async def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", nargs="+")
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument("--seconds", type=int, default=330)
    options = parser.parse_args()
    server = next(x for x in json.loads((compat.HERE / "servers.json").read_text()) if x["id"] == "xray-26.11.9")
    cache = pathlib.Path(os.path.expanduser("~/.cache/zray-compat"))
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="zray-held-") as folder:
        lab = compat.Lab(argparse.Namespace(idle=0, link=[]), pathlib.Path(folder))
        lab.stand = await compat.Stand().start(lab.folder)
        ports = {kind: compat.free_port() for kind in options.kind}
        path = lab.folder / "server.json"
        path.write_text(json.dumps(compat.xray_server(ports, lab.stand)))
        process = await compat.Process("server", [compat.fetch(server, cache), "run", "-c", path], next(iter(ports.values())), lab.folder).start()
        rows = await asyncio.gather(*(one(lab, server, kind, core, way, port, options) for kind, port in ports.items() for core in ("zray", "xray")
                                      for way in ("closed", "half, then closed", "torn with unread data")), return_exceptions=True)
        process.stop()
    print(f"Sockets above the start, seconds after the last of {options.count} connections was left.\n")
    print("| link | client | the application | " + " | ".join(f"{at} s" for at in AT if at <= options.seconds) + " |")
    print("|---" * (3 + sum(at <= options.seconds for at in AT)) + "|")
    print("\n".join(x if isinstance(x, str) else f"failed: {x!r}" for x in rows))


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
