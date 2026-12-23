"""Who ends a slow answer after the application has closed its side: the client, the server or nobody?

    python3 -I lab/cuts.py [--times 10] [--gap 1.0]... [--pieces 40] [--open | --mixed] KIND...

ZRAY and XRAY name the clients, the server is Xray 26.11.9 or --server. Every question has a client of its own behind a tap of its
own, so what ends on the wire belongs to it. The target sends --pieces pieces of 1000 bytes with the same pause between them. Seconds are counted from the moment the application closed its side.
"""
import argparse
import asyncio
import collections
import gc
import json
import os
import pathlib
import socket
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402

CLOSED = 7  # TCP_CLOSE, the first byte of TCP_INFO: the other side has reset the connection


class Tap:
    """A port in front of the server. Notes when each side ends its direction or resets."""

    def __init__(self, server_port):
        self.server_port, self.seen, self.records = server_port, [], []

    async def start(self):
        server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        self.port = server.sockets[0].getsockname()[1]
        return self

    async def serve(self, reader, writer):
        # The loop forgets a socket that has ended, and with it the only strong way to this task: a garbage
        # collection would destroy it and close both sides in the middle of the answer.
        self.task = asyncio.current_task()
        clock = asyncio.get_running_loop().time
        back, server = await asyncio.open_connection("127.0.0.1", self.server_port)

        async def pump(source, sink, who):
            left = b""  # of a TLS record whose end has not come
            try:
                while data := await source.read(65536):
                    left += data
                    while len(left) >= 5 and left[0] in range(20, 25) and len(left) >= 5 + int.from_bytes(left[3:5], "big"):
                        size = int.from_bytes(left[3:5], "big")
                        self.records.append((clock(), who, f"{left[0]}:{size}"))
                        left = left[5 + size:]
                    if left and left[0] not in range(20, 25):  # not TLS any more
                        self.records.append((clock(), who, f"bare {len(left)}"))
                        left = b""
                    sink.write(data)
                    await sink.drain()
                self.seen.append((clock(), who, "end"))
                sink.write_eof()
            except OSError as error:
                self.seen.append((clock(), who, type(error).__name__))
                sink.transport.abort()
            except GeneratorExit:  # nobody ended it: Python destroys the task, and the sockets close with it
                self.seen.append((clock(), who, "destroyed by the stand"))
                raise

        await asyncio.gather(pump(reader, server, "client"), pump(back, writer, "server"))
        writer.close()
        server.close()


class Target:
    """Sends the pieces and notes when the server has given its connection up."""

    def __init__(self, pieces):
        self.pieces, self.gone = pieces, {}

    async def serve(self, reader, writer):
        clock, name = asyncio.get_running_loop().time, None
        try:
            name, gap = (await reader.readline()).decode().split()
            for n in range(self.pieces):
                await asyncio.sleep(float(gap) if n else 0)
                writer.write(b"a" * 1000)
                await asyncio.sleep(0.02)
                if writer.get_extra_info("socket").getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] == CLOSED:
                    self.gone[name] = clock()
                    break
        except OSError:
            self.gone.setdefault(name, clock())
        writer.close()


async def ask(lab, server, kind, core, gap, n, port, target, target_port):
    name = f"{kind}-{core}-{gap}-{n}"
    folder = lab.folder / name
    folder.mkdir()
    tap = await Tap(port).start()
    client = await compat.Cell(lab, core, server, kind, "chrome", True, tap.port, folder).run_client("client")
    clock = asyncio.get_running_loop().time
    is_open = lab.is_open or lab.is_mixed and n % 2 == 1
    try:
        reader, writer, _ = await compat.socks(client.port, 1, target_port)
        writer.write(f"{name} {gap}\n".encode())
        await writer.drain()
        if not is_open:
            writer.write_eof()
        start, count = clock(), 0
        try:
            async with asyncio.timeout(75):
                while data := await reader.read(65536):
                    count += len(data)
                    if lab.collects:
                        await asyncio.sleep(0.02)
                        gc.collect()
            how = "ordinary end"
        except (OSError, TimeoutError) as error:
            how = type(error).__name__
        end = clock()
        writer.close()
        await asyncio.sleep(1.5)  # the target learns of it only with its next piece
        wire = [(round(at - start, 2), who, what) for at, who, what in tap.seen ]
        gone = target.gone.get(name)
        return {"log": client.tail(400).replace("\n", " / "), "kind": kind + (", side left open" if is_open and lab.is_mixed else ""), "core": core, "gap": gap, "pieces": count / 1000, "end": round(end - start, 2), "how": how, "wire": wire, "of": target.pieces, "records": [(round(at - start, 3), who, what) for at, who, what in tap.records], "at": round(start - lab.began),
                "target": gone and round(gone - start, 2)}
    finally:
        client.stop()


def first(row):
    """Who ended it. What the client ended at once is only the application's end, passed on."""
    if row["pieces"] == row["of"]:
        return "whole"
    if any("destroyed" in what and at <= row["end"] + 0.2 for at, _, what in row["wire"]):
        return "THE STAND"
    late = [(at, who) for at, who, _ in row["wire"] if 0.3 < at <= row["end"] + 0.2]
    if late:
        return f"{min(late)[1]} first on the wire"
    return "nothing ended on the wire, " + ("the server left the target" if row["target"] else "the target was not left")


async def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", nargs="+")
    parser.add_argument("--times", type=int, default=10)
    parser.add_argument("--gap", type=float, action="append", help="seconds between the pieces")
    parser.add_argument("--pieces", type=int, default=40)
    parser.add_argument("--open", action="store_true", help="the application does not close its side")
    parser.add_argument("--mixed", action="store_true", help="every second application does not close its side")
    parser.add_argument("--collect", action="store_true", help="collect garbage after every piece: does the stand itself end answers?")
    parser.add_argument("--server", default="xray-26.11.9", help="an id in servers.json")
    options = parser.parse_args()
    asyncio.get_running_loop().set_exception_handler(lambda loop, context: print("the stand:", context["message"], file=sys.stderr))
    server = next(x for x in json.loads((compat.HERE / "servers.json").read_text()) if x["id"] == options.server)
    cache = pathlib.Path(os.path.expanduser("~/.cache/zray-compat"))
    cache.mkdir(parents=True, exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(prefix="zray-cuts-") as folder:
        lab = compat.Lab(argparse.Namespace(idle=0, link=[]), pathlib.Path(folder))
        lab.is_open, lab.is_mixed, lab.collects = options.open, options.mixed, options.collect
        lab.stand = await compat.Stand().start(lab.folder)
        ports = {kind: compat.free_port() for kind in options.kind}
        path = lab.folder / "server.json"
        config, command = compat.FAMILIES[server["family"]]
        path.write_text(json.dumps(config(ports, lab.stand)))
        process = await compat.Process("server", command(compat.fetch(server, cache), path, lab.folder), next(iter(ports.values())), lab.folder).start()
        target = Target(options.pieces)
        lab.began = asyncio.get_running_loop().time()
        listening = await asyncio.start_server(target.serve, "127.0.0.1", 0)
        for gap in options.gap or [1.0]:
            rows += await asyncio.gather(*(ask(lab, server, kind, core, gap, n, port, target, listening.sockets[0].getsockname()[1])
                                           for kind, port in ports.items() for core in ("zray", "xray") for n in range(options.times)),
                                         return_exceptions=True)
        process.stop()
    print("| link | client | server works, s | one piece in | pieces that came | end, s | the application sees | who ended it | target was left, s | ends on the wire |")
    print("|---" * 10 + "|")
    for row in rows:
        if isinstance(row, BaseException):
            print(f"failed: {row!r}")
            continue
        wire = "; ".join(f"{who} {what} {at}" for at, who, what in row["wire"])
        print(f"| {row['kind']} | {row['core']} | {row['at']} | {row['gap']} s | {row['pieces']:g} of {row['of']} | {row['end']} | {row['how']} | {first(row)} "
              f"| {row['target'] or ''} | {wire} |")
    print("\nTLS records (type:length, seconds) of the first cut answers, up to 0.3 s after the client ended the answer\n")
    cut = [row for row in rows if isinstance(row, dict) and row["pieces"] < row["of"] and row["core"] == "zray"]
    whole = [row for row in rows if isinstance(row, dict) and row["pieces"] == row["of"] and row["core"] == "zray"]
    for row in cut[:3] + whole[:2]:
        shown = [f"{who} {what} {at}" for at, who, what in row["records"] if at <= max(row["end"], 0) + 0.3][:40]
        print(f"- {row['kind']}, {row['pieces']:g} of {row['of']}, ended at {row['end']}: " + ", ".join(shown))
    print(f"\nHow {options.server} ends a whole answer: its last TLS record (23:19 is a close_notify) and the end of TCP\n")
    ends = collections.Counter()
    for row in whole:
        last = [what for _, who, what in row["records"] if who == "server"][-1:]
        ends[f"{row['kind']}: {' '.join(last)}, " + (", ".join(sorted({what for _, who, what in row["wire"] if who == "server"})) or "no end")] += 1
    for text, count in ends.most_common(12):
        print(f"- {count} x {text}")
    print("\nWhat the clients of cut answers wrote\n")
    for text, count in collections.Counter(f"{row['kind']}, one in {row['gap']} s: {row['log']}" for row in cut).most_common(12):
        print(f"- {count} x {text}")


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
