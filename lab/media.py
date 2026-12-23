"""Eight files at once up through several programs behind the same server: right after the start, after a rest, and twice more.

    sudo python3 -I lab/media.py --side NAME=PATH... --kind KIND --rounds N --cache DIR --out FILE

60 ms there and back; without a limit of the line, and with 200 and 50 Mbit/s. All clients of a round live at the same
time, but only one sends at a time. Results go to FILE only.
"""
import asyncio
import json
import pathlib
import random
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402
import pace  # noqa: E402
import rough  # noqa: E402
from rough import CLOCK, run  # noqa: E402

SIZE, FILES, TRIP, REST, NEXT, LIMIT = 524_288, 8, 60, 65, 5, 40
LINES = (0, 200, 50)  # Mbit/s, 0: no limit
CLONES = 3


def lines(ports):
    """Every line has its own delay and rate, half of the round trip in each direction, in ordinary packets."""
    run("ip", "link", "set", "lo", "mtu", 1500)
    run("ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off")
    subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)
    bands = 2 * len(ports) + 1
    run("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", bands, "priomap", *[bands - 1] * 16)
    band = 0
    for line, port in ports.items():
        for end in ("dport", "sport"):
            band += 1
            rate = ["rate", f"{line}mbit"] if line else []
            run("tc", "qdisc", "add", "dev", "lo", "parent", f"1:{band}", "netem", "delay", f"{TRIP / 2}ms", *rate, "limit", 100_000)
            run("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", 1, "u32", "match", "ip",
                "protocol", 6, "0xff", "match", "ip", end, port, "0xffff", "flowid", f"1:{band}")


async def send(client, port, up):
    """Seconds until the answer that follows the last byte, or None."""
    start, writer = CLOCK(), None
    try:
        async with asyncio.timeout(LIMIT):
            reader, writer, _ = await compat.socks(client.port, 1, port)
            writer.write((up.to_bytes(4, "big") + (1).to_bytes(4, "big")).ljust(200, b"q") + bytes(up))
            await writer.drain()
            await reader.readexactly(1)
            return round(CLOCK() - start, 4)
    except (OSError, TimeoutError, asyncio.IncompleteReadError, compat.Failed):
        return None
    finally:
        if writer:
            writer.close()


def connections(client, port):
    text = subprocess.run(["ss", "-tnpH", "state", "established", f"( dport = :{port} )"], capture_output=True, text=True).stdout
    return text.count(f"pid={client.child.pid},")


async def turn(cell, server_port, port, alone, delay):
    await asyncio.sleep(delay)
    async with alone:
        client = await cell.run_client("client")
        await asyncio.sleep(0.2)
    got = {"times": [], "connections": [], "memory": []}
    try:
        for wait in (0, REST, NEXT, NEXT):
            await asyncio.sleep(wait)
            async with alone:
                if not got["times"]:
                    got["first"] = await send(client, port, 0)
                got["times"].append(await asyncio.gather(*(send(client, port, SIZE) for _ in range(FILES))))
                got["connections"].append(connections(client, server_port))
                got["memory"].append(pace.memory(client.child))
        return got
    finally:
        client.stop()


async def measure(options, write):
    broken = 0
    with tempfile.TemporaryDirectory(prefix="zray-media-") as folder:
        folder = pathlib.Path(folder)
        stand, server, official, sides = await rough.programs(options, folder)
        wide = await asyncio.start_server(pace.target, "127.0.0.1", 0, limit=1 << 20)
        port = wide.sockets[0].getsockname()[1]
        config, command = compat.FAMILIES[server["family"]]
        ports, processes = {}, []
        for line in LINES:
            ports[line] = compat.free_port()
            path = folder / f"server{line}.json"
            path.write_text(json.dumps(config({options.kind: ports[line]}, stand)))
            processes.append(await compat.Process(f"server{line}", command(official, path, folder), ports[line], folder).start())
        lines(ports)
        for number in range(options.rounds):
            alone = asyncio.Lock()
            jobs = [(line, *side) for line in LINES for side in sides for _ in range(CLONES)]
            random.shuffle(jobs)
            turns = []
            for place, (line, _, lab, core) in enumerate(jobs):
                home = pathlib.Path(tempfile.mkdtemp(dir=folder))
                cell = compat.Cell(lab, core, server, options.kind, "chrome", True, ports[line], home)
                turns.append(turn(cell, ports[line], port, alone, place * 2.0))
            for (line, name, _, _), got in zip(jobs, await asyncio.gather(*turns, return_exceptions=True)):
                if isinstance(got, BaseException):
                    broken, got = broken + 1, {"broken": repr(got)[:600]}
                write({"kind": options.kind, "line": line, "who": name, "round": number, **got})
        for process in processes:
            process.stop()
    return broken


if __name__ == "__main__":
    rough.main(measure, __doc__)
