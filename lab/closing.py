"""Who ends a connection after the application closed its side, and when.

    python3 -I lab/closing.py KIND:SERVER ...      e.g. ss-2022:xray-26.2.6 trojan:trojan-gfw

For this client and the reference: bytes and the end as the application and as the target saw them,
and TCP flags between the client and the server (tcpdump, when it may run). `--times N` repeats every
pair, for losses that depend on timing. Waits up to `--limit` seconds.
"""
import argparse
import asyncio
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402

SIZE = 100_000


async def watch(lab, core, server, program, kind, turn, limit):
    name = f"{server['id']}-{kind}-{core}-{turn}"
    folder = lab.folder / name
    folder.mkdir()
    port, start, target = compat.free_port(), time.monotonic(), {"bytes": 0, "end": None}

    def now():
        return round(time.monotonic() - start, 2)

    async def echo(reader, writer):
        try:
            while data := await reader.read(65536):
                target["bytes"] += len(data)
                writer.write(data)
                await writer.drain()
            target["end"] = now()
        except OSError as error:
            target["end"] = f"{error} at {now()}"
        writer.close()

    listener = await asyncio.start_server(echo, "127.0.0.1", 0)
    config, command = compat.FAMILIES[server["family"]]
    path = folder / "server.json"
    path.write_text(json.dumps(config({kind: port}, lab.stand)))
    process = compat.Process("server", command(program, path, folder), port, folder)
    cell = compat.Cell(lab, core, server, kind, "chrome", True, port, folder)
    capture = folder / "capture.txt"
    dump = None
    try:
        await process.start()
        client = cell.client = await cell.run_client("client")
        if "GITHUB_ACTIONS" in os.environ:
            with open(capture, "wb") as out:
                dump = subprocess.Popen(["sudo", "-n", "tcpdump", "-i", "lo", "-nn", "-l", "-ttt", "tcp", "port", str(port)],
                                        stdout=out, stderr=subprocess.DEVNULL)
            await asyncio.sleep(2)
        reader, writer, _ = await compat.socks(client.port, 1, listener.sockets[0].getsockname()[1])
        start = time.monotonic()
        writer.write(b"h" * SIZE)
        writer.write_eof()
        got, last, end = 0, None, None
        try:
            async with asyncio.timeout(limit):
                while data := await reader.read(65536):
                    got, last = got + len(data), now()
            end = now()
        except TimeoutError:
            end = f"none in {limit} s"
        except OSError as error:
            end = f"{error} at {now()}"
        writer.close()
    finally:
        if dump:
            subprocess.run(["sudo", "-n", "pkill", "-f", f"tcp port {port}"], check=False)
        process.stop()
        if cell.client:
            cell.client.stop()
    text = capture.read_text(errors="replace") if capture.exists() else ""
    lines = [line for line in text.splitlines() if re.match(r"\s*\d+:\d+:\d+\.\d+ .*Flags", line)]
    clock, ends = 0.0, []
    for line in lines:  # `-ttt`: time since the previous packet
        hours, minutes, seconds = line.split()[0].split(":")
        clock += int(hours) * 3600 + int(minutes) * 60 + float(seconds)
        if re.search(r"Flags \[[^\]]*[SFR]", line):
            side = "server" if f".{port} >" in line else "client"
            ends.append(f"    {clock:8.3f} s {side} {re.search(r'Flags .*', line)[0][:90]}")
    return (f"{name}\n  application: {got} of {SIZE} bytes, last at {last} s, end: {end}\n"
            f"  target: {target['bytes']} bytes, end: {target['end']}\n  {len(lines)} packets, SYN, FIN and RST:\n"
            + "\n".join(ends))


async def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pair", nargs="+", metavar="KIND:SERVER")
    parser.add_argument("--times", type=int, default=1)
    parser.add_argument("--limit", type=int, default=330)
    options = parser.parse_args()
    servers = {x["id"]: x for x in json.loads((compat.HERE / "servers.json").read_text())}
    pairs = [(kind, servers[name]) for kind, name in (pair.split(":") for pair in options.pair)]
    cache = pathlib.Path(os.path.expanduser("~/.cache/zray-compat"))
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="zray-closing-") as folder:
        lab = compat.Lab(argparse.Namespace(idle=0, link=[]), pathlib.Path(folder))
        lab.stand = await compat.Stand().start(lab.folder)
        programs = compat.get_programs([servers[name] for name in dict.fromkeys(x["id"] for _, x in pairs)], {}, cache)
        jobs = [watch(lab, core, server, programs[server["id"]], kind, turn, options.limit)
                for turn in range(options.times) for kind, server in pairs for core, program in (("zray", lab.zray), ("xray", lab.xray)) if program]
        results = await asyncio.gather(*jobs, return_exceptions=True)
    for result in results:
        print(result if isinstance(result, str) else f"failed: {result!r}")
    return any(not isinstance(result, str) for result in results)


sys.exit(asyncio.run(main()))
