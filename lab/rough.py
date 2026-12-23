"""Several programs side by side behind the same server and the same bad network, as an application sees them.

    sudo python3 -I lab/rough.py --side NAME=PATH... --kind KIND --rounds N --cache DIR --out FILE

The kernel delays and drops the packets, so TCP repeats them as on a real bad network. A program whose NAME starts
with `reference` is the official one of servers.json. All results go to FILE only, nothing to the output: whoever
runs it decides who may read them. Requests are [role, start, seconds, answered, first byte], times from the event on.
For a machine nobody else uses.
"""
import argparse
import asyncio
import copy
import json
import os
import pathlib
import random
import subprocess
import sys
import tempfile
import time
import traceback

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402

WAIT = 30     # seconds an application waits for one answer
AFTER = 20    # seconds of new requests, one a second, after the network is back
TRIP = 60     # ms there and back
CHAIN = "zray-rough"
CASES = ("calm", "freeze", "switch", "dead", "hello", "pause5", "pause15", "pause20", "gone")
CLOCK = time.monotonic
official_config = compat.xray_client


def with_checks(kind, port, fp, listen, stand, **changes):
    """The official program that also asks whether its shared connections live, which a link does not say."""
    config = official_config(kind, port, fp, listen, stand, **changes)
    if getattr(stand, "checks", False):
        stream = config["outbounds"][0]["streamSettings"]
        if "grpcSettings" in stream:
            stream["grpcSettings"] = stream["grpcSettings"] | {"idle_timeout": 10, "health_check_timeout": 15}
        if "xhttpSettings" in stream:
            stream["xhttpSettings"] = stream["xhttpSettings"] | {"extra": {"xmux": {
                "maxConcurrency": "16-32", "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000", "hKeepAlivePeriod": 10}}}
        stream["sockopt"] = {"tcpUserTimeout": 15_000, "tcpKeepAliveIdle": 10, "tcpKeepAliveInterval": 5}
    return config


compat.xray_client = with_checks


def run(*args):
    subprocess.run([str(x) for x in args], check=True, capture_output=True)


class Road:
    """A port in front of a server's. Between it and the client the kernel delays and drops."""

    def __init__(self, server_port, cut_hello=0):
        self.server_port, self.port, self.cut_hello = server_port, compat.free_port(), cut_hello
        self.opened, self.cut, self.hellos, self.peers, self.rules, self.sockets = 0, 0, [], set(), [], []

    async def start(self):
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", self.port, backlog=512)
        return self

    async def serve(self, reader, writer):
        self.opened += 1
        peer = writer.get_extra_info("peername")[1]
        self.peers.add(peer)
        back = None

        async def pump(source, sink):
            while data := await source.read(65536):
                sink.write(data)
                await sink.drain()
            sink.write_eof()

        try:
            head = await reader.readexactly(5)
            head += await reader.readexactly(int.from_bytes(head[3:5], "big"))
            self.hellos.append(len(head))
            if self.cut_hello and len(head) > self.cut_hello:  # its tail is lost, and all that follows
                self.cut += 1
                self.drop(peer)
                await asyncio.sleep(120)
                return
            answers, back = await asyncio.open_connection("127.0.0.1", self.server_port)
            back.write(head)
            async with asyncio.TaskGroup() as group:
                group.create_task(pump(reader, back))
                group.create_task(pump(answers, writer))
        except* (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            self.peers.discard(peer)
            for one in (writer, back):
                if one:
                    one.close()

    def rule(self, *more, end, client=None):
        ends = ("--sport", "--dport") if end == "up" else ("--dport", "--sport")
        return ["-p", "tcp", ends[1], self.port, *([ends[0], client] if client else []), *more, "-j", "DROP"]

    def drop(self, client=None, *more):
        """All packets, or those of one connection, in both directions."""
        for end in ("up", "down"):
            rule = self.rule(*more, end=end, client=client)
            run("iptables", "-w", "-A", CHAIN, *rule)
            self.rules.append(rule)

    def restore(self):
        for rule in self.rules:
            run("iptables", "-w", "-D", CHAIN, *rule)
        self.rules = []

    def freeze_after(self, size):
        """A connection falls silent once the server's side has sent this many bytes."""
        self.drop(None, "-m", "connbytes", "--connbytes", f"{size}:", "--connbytes-dir", "reply",
                  "--connbytes-mode", "bytes")


async def count_sockets(roads):
    """What every client has open to its road: those that TCP has not opened yet as well."""
    by_port = {road.port: road for road in roads}
    while True:
        now = {road.port: set() for road in roads}
        for line in pathlib.Path("/proc/net/tcp").read_text().splitlines()[1:]:
            words = line.split()
            port = int(words[2].rsplit(":", 1)[1], 16)
            if port in by_port and words[3] in ("01", "02"):  # established, SYN sent
                now[port].add(int(words[1].rsplit(":", 1)[1], 16))
        for port, live in now.items():
            by_port[port].sockets.append((CLOCK(), live))
        await asyncio.sleep(0.2)


def slow_down(ports, trip=TRIP, packets=True):
    """Half of the round trip in each direction, in packets of an ordinary size."""
    if packets:
        run("ip", "link", "set", "lo", "mtu", 1500)
        run("ethtool", "-K", "lo", "tso", "off", "gso", "off", "gro", "off")
    subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)  # of the round before
    run("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", 2, "priomap", *[1] * 16)
    run("tc", "qdisc", "add", "dev", "lo", "parent", "1:1", "netem", "delay", f"{trip / 2}ms", "limit", 100_000)
    for port in ports:
        for end in ("dport", "sport"):
            run("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", 1, "u32", "match", "ip",
                "protocol", 6, "0xff", "match", "ip", end, port, "0xffff", "flowid", "1:1")


async def target(reader, writer):
    """Reads how much to answer and how long to think."""
    try:
        words = await reader.readexactly(200)
        size, tenths = int.from_bytes(words[:4], "big"), words[4]
        await asyncio.sleep(tenths / 10)
        writer.write(b"a" * size)
        await writer.drain()
        await reader.read(1)
    except (OSError, asyncio.IncompleteReadError):
        pass
    writer.close()


async def ask(client, port, role, zero, log, size=1000, tenths=0, after=0.0):
    await asyncio.sleep(after)
    start, writer, good, first = CLOCK(), None, False, None
    try:
        async with asyncio.timeout(WAIT):
            reader, writer, _ = await compat.socks(client.port, 1, port)
            writer.write((size.to_bytes(4, "big") + bytes([tenths])).ljust(200, b"q"))
            await reader.readexactly(1)
            first = CLOCK() - start
            await reader.readexactly(size - 1)
            good = True
    except (OSError, TimeoutError, asyncio.IncompleteReadError, compat.Failed):
        pass
    if writer:
        writer.close()
    log.append([role, round(start - zero, 2), round(CLOCK() - start, 3), int(good), first and round(first, 3)])
    return good


def result(road, log, zero, back, end, opened):
    """`sockets`: from the event on, all, the most at a time, those of the first 20 s, those of the first 60 s."""
    before = set().union(*(live for at, live in road.sockets if at < zero))
    seen = [(at - zero, live - before) for at, live in road.sockets if at >= zero]
    until = [len(set().union(*(live for at, live in seen if at < limit))) for limit in (end, 20.5, 60.5)]
    return {"back": round(back, 2), "opened": road.opened - opened, "cut": road.cut, "hellos": road.hellos[:6],
            "sockets": [until[0], max((len(live) for _, live in seen), default=0), *until[1:]],
            "asked": sorted(log, key=lambda x: x[1])}


async def cell(lab, core, server, kind, case, road, port):
    folder = pathlib.Path(tempfile.mkdtemp(dir=lab.folder))
    client = await compat.Cell(lab, core, server, kind, "chrome", True, road.port, folder).run_client("client")
    log, back = [], 0.0
    try:
        if case not in ("dead", "hello", "freeze"):  # a connection that works, and that knows its round trip
            for _ in range(2):
                if not await ask(client, port, "warm", CLOCK(), [], 1000):
                    raise RuntimeError(f"no answer on a good network: {client.tail(300)}")
        if case == "freeze":
            road.freeze_after(16_384)
        if case == "dead":
            road.drop()
        opened, zero = road.opened, CLOCK()
        if case in ("freeze", "hello"):
            jobs = [ask(client, port, "big", zero, log, 200_000, 0, n / 2) for n in range(4)] if case == "freeze" else []
            await asyncio.gather(*jobs, *(ask(client, port, "new", zero, log, 1000, 0, n) for n in range(AFTER)))
        else:
            old = [asyncio.create_task(ask(client, port, "old", zero, log, 1000, 10, n / 100)) for n in range(8)]
            await asyncio.sleep(0.5)
            event = CLOCK() - zero
            if case == "switch":
                for peer in list(road.peers):
                    road.drop(peer)
            if case.startswith("pause"):
                back = float(case.removeprefix("pause"))
                road.drop()
            if case == "dead":
                back = 15.0
            if case == "gone":
                road.drop()
                for n in range(60):
                    old.append(asyncio.create_task(ask(client, port, "new", zero, log, 1000, 0, 0.3 + n)))
                await asyncio.gather(*old)
                return result(road, log, zero, event, 95, opened)
            new = [asyncio.create_task(ask(client, port, "new", zero, log, 1000, 0, 0.3 + n)) for n in range(int(back) + AFTER)]
            if back:
                await asyncio.sleep(back)
                road.restore()
            back = CLOCK() - zero if back else event
            await asyncio.gather(*old, *new)
        return result(road, log, zero, back, back + AFTER, opened)
    finally:
        client.stop()


async def programs(options, folder):
    servers = {x["id"]: x for x in json.loads((compat.HERE / "servers.json").read_text())}
    server = servers["xray-26.11.9"]
    official = compat.fetch(server, options.cache)
    stand = await compat.Stand().start(folder)
    sides = []
    for name, path in (side.split("=", 1) for side in options.side):
        lab = compat.Lab(argparse.Namespace(idle=0, link=[]), folder)
        lab.stand, lab.zray, lab.xray = copy.copy(stand), path, official
        lab.stand.checks = name.endswith("-checks")
        sides.append((name, lab, "xray" if name.startswith("reference") else "zray"))
    return stand, server, official, sides


async def measure(options, write):
    with tempfile.TemporaryDirectory(prefix="zray-rough-") as folder:
        folder = pathlib.Path(folder)
        stand, server, official, sides = await programs(options, folder)
        slow = await asyncio.start_server(target, "127.0.0.1", 0, backlog=1000)
        port = slow.sockets[0].getsockname()[1]
        config, command = compat.FAMILIES[server["family"]]
        ports = {options.kind: compat.free_port()}
        path = folder / "server.json"
        path.write_text(json.dumps(config(ports, stand)))
        process = await compat.Process("server", command(official, path, folder), ports[options.kind], folder).start()
        run("sysctl", "-w", "net.netfilter.nf_conntrack_acct=1")
        run("iptables", "-w", "-N", CHAIN)
        run("iptables", "-w", "-I", "INPUT", "-j", CHAIN)
        broken = 0
        try:
            for number in range(options.rounds):
                jobs = [(case, *side) for case in options.case or CASES for side in sides]
                random.shuffle(jobs)
                roads = [await Road(ports[options.kind], 1400 if job[0] == "hello" else 0).start() for job in jobs]
                slow_down([road.port for road in roads])
                counting = asyncio.create_task(count_sockets(roads))
                tasks = []
                for (case, _, lab, core), road in zip(jobs, roads):
                    tasks.append(asyncio.create_task(cell(lab, core, server, options.kind, case, road, port)))
                    await asyncio.sleep(0.1)
                for (case, name, _, _), got in zip(jobs, await asyncio.gather(*tasks, return_exceptions=True)):
                    if isinstance(got, BaseException):
                        broken += 1
                        got = {"broken": repr(got)[:600]}
                    write({"kind": options.kind, "case": case, "who": name, "round": number, **got})
                counting.cancel()
                for road in roads:
                    road.server.close()
                run("iptables", "-w", "-F", CHAIN)
                write({"round": number, "load": os.getloadavg()[0]})
        finally:
            process.stop()
    return broken


def main(measure, doc):
    parser = argparse.ArgumentParser(description=doc, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--side", action="append", required=True)
    parser.add_argument("--kind", required=True)
    parser.add_argument("--case", action="append", choices=CASES)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--cache", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    options = parser.parse_args()
    options.cache.mkdir(parents=True, exist_ok=True)
    with options.out.open("a") as out:
        def write(line):
            out.write(json.dumps(line, separators=(",", ":")) + "\n")
            out.flush()

        try:
            broken = asyncio.run(measure(options, write))
        except BaseException:  # the reason is for whoever may read the results
            write({"stopped": traceback.format_exc()[-3000:]})
            broken = 1
    sys.stdout.flush()
    os._exit(bool(broken))


if __name__ == "__main__":
    main(measure, __doc__)
