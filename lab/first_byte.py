"""Where the first datagram over HTTPUpgrade gets lost: bare sockets, this client and the reference one, with the
time between the server's 101 and the client's next bytes set and recorded.

    python3 -I lab/first_byte.py --part 1/4 [--seconds 30]
"""
import argparse, asyncio, collections, json, os, pathlib, ssl, struct, sys, tempfile, time, uuid
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat

KIND = "upgrade-tls"
UUID = uuid.UUID(compat.USER).bytes
SERVERS = ["sing-box-1.12.12", "sing-box-1.14.10", "xray-26.11.9"]


async def raw(port, target, udp, gap, tls=None):
    """One VLESS question right after the 101, `gap` seconds later at the earliest."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=tls,
                                                   server_hostname=compat.NAME if tls else None)
    try:
        writer.write(f"GET /u HTTP/1.1\r\nHost: {compat.NAME}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".encode())
        head = await reader.readuntil(b"\r\n\r\n")
        assert b" 101 " in head, head
        if gap:
            await asyncio.sleep(gap)
        ask = b"\0" + UUID + b"\0" + (b"\2" if udp else b"\1") + struct.pack(">H", target) + b"\x01\x7f\0\0\x01"
        writer.write(ask + (b"\0\1x" if udp else b"x"))
        want = b"\0\0\0\1x" if udp else b"\0\0x"
        return "ok" if await asyncio.wait_for(reader.readexactly(len(want)), 4) == want else "other bytes"
    except (TimeoutError, asyncio.IncompleteReadError, ConnectionError) as error:
        return f"lost ({type(error).__name__})"
    finally:
        writer.close()


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        self.transport.sendto(data, address)


async def echo(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
    except ConnectionError:
        pass
    writer.close()


class Relay:
    """Ends the client's TLS, so what it sends is seen, and holds its first bytes after the 101 for `gap`."""

    def __init__(self, port, gap, stand):
        self.server, self.gap, self.sent = port, gap, collections.Counter()
        self.waits = []
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(stand.cert, stand.key)
        self.tls.set_alpn_protocols(["http/1.1"])

    async def start(self):
        self.listener = await asyncio.start_server(self.serve, "127.0.0.1", 0, ssl=self.tls)
        self.port = self.listener.sockets[0].getsockname()[1]
        return self

    async def serve(self, reader, writer):
        there = None
        try:
            back, there = await asyncio.open_connection("127.0.0.1", self.server)
            there.write(await reader.readuntil(b"\r\n\r\n"))
            writer.write(await back.readuntil(b"\r\n\r\n"))
            answered = time.perf_counter()

            async def up():
                first = await reader.read(65536)
                self.waits.append(time.perf_counter() - answered)
                self.sent[first[:17] == b"\0" + UUID] += 1
                if self.gap:
                    await asyncio.sleep(self.gap)
                there.write(first)
                while data := await reader.read(65536):
                    there.write(data)

            async def down():
                while data := await back.read(65536):
                    writer.write(data)
                writer.close()
            ways = [asyncio.create_task(up()), asyncio.create_task(down())]
            await asyncio.wait(ways, return_when=asyncio.FIRST_COMPLETED)
            for way in ways:
                way.cancel()
            await asyncio.gather(*ways, return_exceptions=True)
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            if there:
                there.close()


async def proxied(port, target):
    """Two datagrams of one SOCKS association: the second tells a dead session from a lost datagram."""
    _, control, relay = await compat.socks(port, 3, 0)
    transport, inbox = await asyncio.get_running_loop().create_datagram_endpoint(
        compat.Inbox, remote_addr=("127.0.0.1", relay))
    out = []
    try:
        for word in (b"1", b"2"):
            transport.sendto(b"\0\0\0\x01\x7f\0\0\x01" + struct.pack(">H", target) + word)
            try:
                await asyncio.wait_for(inbox.queue.get(), 4)
                out.append(1)
            except TimeoutError:
                out.append(0)
    finally:
        transport.close()
        control.close()
    return tuple(out)


async def many(name, log, once, seconds, workers=4):
    seen, end, before = collections.Counter(), time.monotonic() + seconds, len(log.read_bytes())

    async def worker():
        while time.monotonic() < end:
            seen[await once()] += 1
    await asyncio.gather(*(worker() for _ in range(workers)))
    await asyncio.sleep(0.2)
    bad = log.read_bytes()[before:].count(b"unknown version: 91")
    print(f"RESULT {name}: {dict(seen)}; the server says 'unknown version: 91' {bad} times", flush=True)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", default="1/1")
    ap.add_argument("--seconds", type=float, default=30)
    ap.add_argument("--report")
    ap.add_argument("--servers", nargs="*", default=SERVERS)
    ap.add_argument("--program", help="instead of the released server")
    options = ap.parse_args()
    root = pathlib.Path(tempfile.mkdtemp())
    lab = compat.Lab(argparse.Namespace(idle=0, link=[]), root)
    lab.stand = stand = await compat.Stand().start(root)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(Echo, local_addr=("127.0.0.1", 0))
    udp = transport.get_extra_info("sockname")[1]
    tcp = (await asyncio.start_server(echo, "127.0.0.1", 0)).sockets[0].getsockname()[1]
    trust = ssl._create_unverified_context()
    cache = pathlib.Path(os.path.expanduser("~/.cache/zray-compat"))
    cache.mkdir(parents=True, exist_ok=True)
    jobs, running = [], []
    for server in json.loads((compat.HERE / "servers.json").read_text()):
        if server["id"] not in options.servers:
            continue
        config, command = compat.FAMILIES[server["family"]]
        for is_plain in (True, False):
            folder = root / f"{server['id']}-{is_plain}"
            folder.mkdir()
            port = compat.free_port()
            made = config({KIND: port}, stand)
            for inbound in made["inbounds"] if is_plain else ():
                inbound.pop("tls", None)
                inbound.get("streamSettings", {}).pop("security", None)
                inbound.get("streamSettings", {}).pop("tlsSettings", None)
            path = folder / "server.json"
            path.write_text(json.dumps(made))
            program = options.program or compat.fetch(server, cache)
            process = await compat.Process("server", command(program, path, folder), port, folder).start()
            running.append(process)
            name = f"{server['id']} {'plain' if is_plain else 'tls'}"
            for gap in (0, 0.001, 0.005, 0.02):
                for is_udp in (True, False):
                    if is_plain or not gap:
                        jobs.append((f"{name}, bare socket, {'udp' if is_udp else 'tcp'}, {gap * 1000:g} ms after 101",
                                     process, lambda p=port, u=is_udp, g=gap, t=None if is_plain else trust:
                                     raw(p, udp if u else tcp, u, g, t), None))
            for core in ("zray", "xray"):
                if not getattr(lab, core):
                    continue
                for gap in (0, 0.005) if is_plain else (None,):
                    relay = await Relay(port, gap, stand).start() if is_plain else None
                    cell = compat.Cell(lab, core, server, KIND, "chrome", True, relay.port if relay else port, folder)
                    client = await cell.run_client(f"{core}-{gap}")
                    running.append(client)
                    how = f"through a relay that holds {gap * 1000:g} ms" if relay else "directly"
                    jobs.append((f"{name}, {core} {how}", process, lambda c=client: proxied(c.port, udp), relay))
    part, parts = map(int, options.part.split("/"))
    for name, process, once, relay in jobs[part - 1::parts]:
        await many(name, process.log, once, options.seconds)
        if relay:
            waits = sorted(relay.waits)
            print(f"   the client's bytes after the 101 began with a whole VLESS header: {dict(relay.sent)}; "
                  f"came after {waits[len(waits) // 2] * 1e6:.0f} us (median)", flush=True)
    if options.report:
        pathlib.Path(options.report).write_text("see the log\n")
    for process in running:
        process.stop()
    sys.stdout.flush()
    os._exit(0)

asyncio.run(main())
