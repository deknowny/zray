"""How fast several programs are behind the same server, one after another in a random order.

    sudo python3 -I lab/pace.py --side NAME=PATH... --kind KIND --rounds N --cache DIR --out FILE

Every turn is a new client: its first answer, its second, 50 MB down, 50 MB up, its processor time and memory.
Without delay the work counts, with 50 ms there and back the waiting. Results go to FILE only.
"""
import asyncio
import json
import os
import pathlib
import random
import sys
import tempfile
import traceback

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402
import rough  # noqa: E402
from rough import CLOCK, run  # noqa: E402

SIZE, TRIPS, LIMIT = 50_000_000, (0, 50), 60


async def target(reader, writer):
    try:
        words = await reader.readexactly(200)
        left, size = int.from_bytes(words[:4], "big"), int.from_bytes(words[4:8], "big")
        while left:
            data = await reader.read(min(left, 262_144))
            if not data:
                break
            left -= len(data)
        writer.write(bytes(size))
        await writer.drain()
        await reader.read(1)
    except (OSError, asyncio.IncompleteReadError):
        pass
    writer.close()


async def ask(client, port, up, down):
    """Seconds to the first byte and to the last, or None."""
    start, writer = CLOCK(), None
    try:
        async with asyncio.timeout(LIMIT):
            reader, writer, _ = await compat.socks(client.port, 1, port)
            writer.write((up.to_bytes(4, "big") + down.to_bytes(4, "big")).ljust(200, b"q"))
            for _ in range(up // 250_000):
                writer.write(bytes(250_000))
                await writer.drain()
            await reader.readexactly(1)
            first, left = CLOCK() - start, down - 1
            while left:
                data = await reader.read(min(left, 262_144))
                if not data:
                    return None
                left -= len(data)
            return round(first, 4), round(CLOCK() - start, 4)
    except (OSError, TimeoutError, asyncio.IncompleteReadError, compat.Failed):
        return None
    finally:
        if writer:
            writer.close()


def used(child):
    fields = pathlib.Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def memory(child):
    status = pathlib.Path(f"/proc/{child.pid}/status").read_text()
    return {name: int(status.split(f"{name}:")[1].split()[0]) for name in ("VmRSS", "VmHWM")}


async def turn(lab, core, server, kind, server_port, port):
    folder = pathlib.Path(tempfile.mkdtemp(dir=lab.folder))
    client = await compat.Cell(lab, core, server, kind, "chrome", True, server_port, folder).run_client("client")
    try:
        await asyncio.sleep(0.2)
        got = {"first": await ask(client, port, 0, 1000), "second": await ask(client, port, 0, 1000), "small": memory(client.child)}
        for name, up, down in (("down", 0, SIZE), ("up", SIZE, 1)):
            before = used(client.child)
            got[name] = await ask(client, port, up, down)
            got[f"{name}_cpu"] = round(used(client.child) - before, 2)
        return got | {"memory": memory(client.child)}
    finally:
        client.stop()


async def measure(options, write):
    broken = 0
    with tempfile.TemporaryDirectory(prefix="zray-pace-") as folder:
        folder = pathlib.Path(folder)
        stand, server, official, sides = await rough.programs(options, folder)
        wide = await asyncio.start_server(target, "127.0.0.1", 0, limit=1 << 20)
        port = wide.sockets[0].getsockname()[1]
        config, command = compat.FAMILIES[server["family"]]
        ports, processes = {}, []
        for trip in TRIPS:
            ports[trip] = compat.free_port()
            path = folder / f"server{trip}.json"
            path.write_text(json.dumps(config({options.kind: ports[trip]}, stand)))
            processes.append(await compat.Process(f"server{trip}", command(official, path, folder), ports[trip], folder).start())
        # Packets of an ordinary size: with those of the loopback interface (64 KB) TCP opens its window only sometimes.
        run("ip", "link", "set", "lo", "mtu", 1500)
        rough.slow_down([ports[50]], 50, packets=False)
        for number in range(options.rounds):
            jobs = [(trip, *side) for trip in random.sample(TRIPS, 2) for side in random.sample(sides, len(sides))]
            for trip, name, lab, core in jobs:
                try:
                    got = await turn(lab, core, server, options.kind, ports[trip], port)
                except Exception as error:
                    broken, got = broken + 1, {"broken": repr(error)[:600]}
                write({"kind": options.kind, "trip": trip, "who": name, "round": number, "load": round(os.getloadavg()[0], 1), **got})
        for process in processes:
            process.stop()
    return broken


if __name__ == "__main__":
    rough.main(measure, __doc__)
