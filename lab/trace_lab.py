"""What an onlooker sees of a long upload: every connection and its TLS records, their time, direction and size.

    sudo python3 -I lab/trace.py --side NAME=PATH... --kind KIND --rounds N --cache DIR --out FILE

The line is RATE Mbit/s, TRIP ms there and back, LOSS percent. Records go to FILE.records: connection (H), milliseconds
since its opening (I), 1 for up (B), size (H). Nothing of their contents is kept.
"""
import asyncio
import json
import os
import pathlib
import random
import struct
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402
import rough  # noqa: E402
from rough import CLOCK, run  # noqa: E402

RATE, TRIP, LOSS = int(os.environ["RATE"]), int(os.environ["TRIP"]), os.environ["LOSS"]
SECONDS, RECORD = int(os.environ.get("SECONDS_UP", 60)), struct.Struct("<HIBH")
if mode := os.environ.get("XHTTP_MODE"):
    compat.TRANSPORTS["xhttp"][3]["mode"] = mode



# Protocols that seal by themselves, over WebSocket and gRPC: ciphertext is longer than what the application wrote.
SEALED = {f"{carrier}-tls-{name}": name for carrier in ("ws", "grpc") for name in ("ss2022", "vm", "native", "xorpub", "random")}
plain_server, plain_link = compat.xray_server, compat.share_link


def server_config(ports, stand):
    config = plain_server(ports, stand)
    for kind, inbound in zip(ports, config["inbounds"]):
        if SEALED.get(kind) == "ss2022":
            inbound |= {"protocol": "shadowsocks", "settings": {
                "method": compat.METHODS["ss-2022"], "password": compat.password("ss-2022"), "network": "tcp"}}
        elif SEALED.get(kind) == "vm":
            inbound |= {"protocol": "vmess", "settings": {"clients": [{"id": compat.USER}]}}
        elif kind in SEALED:
            inbound["settings"]["decryption"] = f"mlkem768x25519plus.{SEALED[kind]}.600s.{compat.PRIVATE}"
    return config


def share_link(kind, port, fp, stand, **changes):
    if kind not in SEALED:
        return plain_link(kind, port, fp, stand, **changes)
    secret = compat.urllib.parse.quote(compat.password("ss-2022"), safe="")
    who = f"ss://{compat.METHODS['ss-2022']}:{secret}" if SEALED[kind] == "ss2022" else f"vmess://{compat.USER}"
    more = ""
    if SEALED[kind] not in ("ss2022", "vm"):
        who, more = f"vless://{compat.USER}", f"&encryption=mlkem768x25519plus.{SEALED[kind]}.0rtt.{compat.PUBLIC}"
    carrier = compat.urllib.parse.urlencode(compat.transport(kind)[3])
    return f"{who}@127.0.0.1:{port}?{carrier}&security=tls&sni={compat.NAME}&fp={fp}&pcs={stand.pin}{more}#x"


compat.share_link = share_link
compat.FAMILIES["xray"] = (server_config, *compat.FAMILIES["xray"][1:])


class Onlooker:
    """A port in front of the server's, on the server's side of the slow line."""

    def __init__(self, server_port, records):
        self.server_port, self.records, self.connections = server_port, records, []

    async def start(self):
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0, limit=1 << 20)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def serve(self, reader, writer):
        number, zero = len(self.connections), CLOCK()
        one = {"opened": zero, "closed": None, "up": 0, "down": 0}
        self.connections.append(one)
        answers, back = await asyncio.open_connection("127.0.0.1", self.server_port, limit=1 << 20)

        async def pump(source, sink, is_up):
            head, left = b"", 0
            while data := await source.read(1 << 18):
                now, place = round((CLOCK() - zero) * 1000), 0
                one["up" if is_up else "down"] += len(data)
                while place < len(data):
                    if left:
                        step = min(left, len(data) - place)
                        place, left = place + step, left - step
                        continue
                    step = 5 - len(head)
                    head, place = head + data[place:place + step], place + step
                    if len(head) == 5:
                        left = int.from_bytes(head[3:5], "big")
                        self.records.write(RECORD.pack(number, now, is_up, left))
                        head = b""
                sink.write(data)
                await sink.drain()
            sink.write_eof()

        try:
            async with asyncio.TaskGroup() as group:
                group.create_task(pump(reader, back, True))
                group.create_task(pump(answers, writer, False))
        except* OSError:
            pass
        finally:
            one["closed"] = CLOCK()
            writer.close()
            back.close()


def slow_line(port):
    """Up and down are lines of their own, with a queue of 100 ms."""
    limit = max(50, RATE * 1_000_000 // 8 * (TRIP // 2 + 100) // 1000 // 1500)
    subprocess_quiet("tc", "qdisc", "del", "dev", "lo", "root")
    run("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", 3, "priomap", *[2] * 16)
    for band, end in ((1, "dport"), (2, "sport")):
        loss = ["loss", f"{LOSS}%"] if LOSS != "0" else []
        run("tc", "qdisc", "add", "dev", "lo", "parent", f"1:{band}", "netem", "delay", f"{TRIP / 2}ms", *loss,
            "rate", f"{RATE}mbit", "limit", limit)
        run("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", 1, "u32", "match", "ip",
            "protocol", 6, "0xff", "match", "ip", end, port, "0xffff", "flowid", f"1:{band}")


def subprocess_quiet(*args):
    try:
        run(*args)
    except Exception:  # there may be none
        pass


async def swallow(reader, writer):
    got = 0
    try:
        while data := await reader.read(1 << 18):
            got += len(data)
    except OSError:
        pass
    swallow.got = got
    writer.close()


async def upload(client, port):
    """Uploads for SECONDS, then stays for five more. How long it lasted."""
    start = CLOCK()
    reader, writer, _ = await compat.socks(client.port, 1, port)
    try:
        while CLOCK() - start < SECONDS:
            writer.write(bytes(int(os.environ.get("WRITE", 65_536))))
            await asyncio.wait_for(writer.drain(), 30)
        return round(CLOCK() - start, 1)
    finally:
        await asyncio.sleep(5)
        writer.close()


async def measure(options, write):
    broken = 0
    with tempfile.TemporaryDirectory(prefix="zray-trace-") as folder:
        folder = pathlib.Path(folder)
        stand, server, official, sides = await rough.programs(options, folder)
        wide = await asyncio.start_server(swallow, "127.0.0.1", 0, limit=1 << 20)
        port = wide.sockets[0].getsockname()[1]
        config, command = compat.FAMILIES[server["family"]]
        server_port = compat.free_port()
        path = folder / "server.json"
        path.write_text(json.dumps(config({options.kind: server_port}, stand)))
        process = await compat.Process("server", command(official, path, folder), server_port, folder).start()
        run("ip", "link", "set", "lo", "mtu", 1500)
        run("ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off")
        for number in range(options.rounds):
            for name, lab, core in random.sample(sides, len(sides)):
                records = options.out.with_name(f"{name}-{number}.records")
                got = {}
                with records.open("wb") as handle:
                    onlooker = await Onlooker(server_port, handle).start()
                    slow_line(onlooker.port)
                    place = pathlib.Path(tempfile.mkdtemp(dir=folder))
                    swallow.got = None
                    try:
                        client = await compat.Cell(lab, core, server, options.kind, "chrome", True, onlooker.port, place).run_client("client")
                        try:
                            got["lasted"] = await upload(client, port)
                        finally:
                            client.stop()
                    except Exception as error:
                        broken, got["broken"] = broken + 1, repr(error)[:600]
                    await asyncio.sleep(2)
                    onlooker.server.close()
                zero = min((one["opened"] for one in onlooker.connections), default=0)
                connections = [{key: round(value - zero, 2) if key in ("opened", "closed") and value else value
                                for key, value in one.items()} for one in onlooker.connections]
                write({"who": name, "round": number, "rate": RATE, "trip": TRIP, "loss": LOSS, "arrived": swallow.got,
                       "connections": connections, **got})
        process.stop()
    return broken


if __name__ == "__main__":
    rough.main(measure, __doc__)
