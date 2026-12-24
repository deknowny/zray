"""Hours of ordinary work over a network that keeps breaking: what this client keeps, loses and never frees.

    sudo python3 -I lab/soak.py --zray PATH --xray PATH [--link NAME]... [--hours 5] [--seed 1] [--out DIR]

Linux and root: two network namespaces, `phone` and `world`, joined by one cable; nothing leaves the machine.
With --relay neither is needed: the network is a relay in this process, on 127.0.0.1. It cuts, swallows and
forgets connections, but the client's own address never changes, so its watch over addresses is not tried.
Every link has a client of its own that lives from the first minute to the last, and a reference client next to
it (Xray, for Hysteria 2 sing-box) with the same load: talks, downloads, short and torn connections, UDP,
long silence. Every minute or two something happens to the network. Every `--quiet` minutes the applications
close everything, and what the client still holds is measured: memory, descriptors, threads. With --heap the end
is `--rest` minutes of silence, measured every minute; then the servers go away, and `--closings` times come back for one
message and go again. What is kept of one closed connection stays the same from time to time, a leak adds up.

A failure counts as `calm` when no event touched the connection: it was opened 30 s or more after the last one
ended and failed before the next. The exit code is 1 when this client died, came back later than 60 s after an
event, holds more and more, or fails in calm more often than the reference.
"""
import argparse
import asyncio
import base64
import collections
import json
import os
import pathlib
import random
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import time
import types

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402

WORLD, PHONES = "192.0.2.1", ("192.0.2.2", "192.0.2.3", "192.0.2.4")
LINKS = ["vision", "vless-tls-vision", "trojan", "ss-aes256", "ss-2022", "vmess", "vmess-ws", "ws-tls",
         "upgrade-tls", "grpc-tls", "grpc-reality", "xhttp-tls", "xhttp-reality", "hy2", "hy2-obfs", "tuic"]
SING_BOX = "sing-box-1.14.10"  # the reference for Hysteria 2, the server for TUIC
USUAL = "delay 20ms limit 20000"
PATIENCE = 30    # seconds an application waits for an answer
BACK_WITHIN = 60  # seconds after an event for a new connection to work
SETTLE = 90      # seconds a client has to let go after the applications closed everything
CLOSED = (SETTLE, 300, 900)  # with --heap: seconds without servers at which the memory is measured
HELD = 25        # sockets it may keep after that: its own and shared connections
SPINS = 4  # seconds of the processor within 5 s, or 30 s on macOS: more than these applications ask for


def run(*args, check=True):
    done = subprocess.run([str(x) for x in args], capture_output=True, text=True, timeout=30)
    if check and done.returncode:
        raise SystemExit(f"{' '.join(map(str, args))}: {done.stderr.strip()}")
    return done.stdout


def network_down():
    for name in ("phone", "world"):
        run("ip", "netns", "del", f"soak-{name}", check=False)


def network_up():
    network_down()
    for name in ("phone", "world"):
        run("ip", "netns", "add", f"soak-{name}")
    run("ip", "link", "add", "soak-phone", "type", "veth", "peer", "name", "soak-world")
    for name, address in (("phone", PHONES[0]), ("world", WORLD)):
        run("ip", "link", "set", f"soak-{name}", "netns", f"soak-{name}")
        inside = ("ip", "netns", "exec", f"soak-{name}")
        run(*inside, "ip", "address", "add", f"{address}/24", "dev", f"soak-{name}")
        run(*inside, "ip", "link", "set", "lo", "up")
        run(*inside, "ip", "link", "set", f"soak-{name}", "up")
        run(*inside, "tc", "qdisc", "add", "dev", f"soak-{name}", "root", "netem", *USUAL.split())


def server_of(kind):
    return "hysteria-2.14.1" if compat.is_hy2(kind) else SING_BOX if kind == "tuic" else "xray-26.11.9"


def in_world(*args):
    return ["ip", "netns", "exec", "soak-world", *map(str, args)]


def netem(spec):
    for name in ("phone", "world"):
        run("ip", "netns", "exec", f"soak-{name}", "tc", "qdisc", "replace", "dev", f"soak-{name}", "root", "netem", *spec.split())


async def world(folder):
    """The other process: what stands behind the servers, in the namespace of the world."""
    stand = await compat.Stand().start(folder)
    names = ("cert", "key", "pin", "old_site", "new_site", "echo_port", "http_port", "fallback_port", "udp_port")
    ready = folder / "stand.part"
    ready.write_text(json.dumps({name: getattr(stand, name) for name in names}))
    ready.rename(folder / "stand.json")
    await asyncio.Event().wait()


OWN = 1024        # KB the program itself, without what glibc keeps, may gain from its third measurement to the end
STEP = 64         # KB between the medians of two hours that are nothing but noise


def grows(used):
    """Is the memory the program itself uses still growing? What it used in the quiet minutes, KB, oldest first."""
    if len(used) >= 6 and (gained := statistics.median(used[-3:]) - statistics.median(used[2:5])) > OWN:
        return f"{gained:.0f} KB more than at the start"
    half = min(4, (len(used) - 2) // 2)  # with a measurement every 15 minutes: the last hour and the one before it
    if half >= 3:
        before, last = used[-2 * half:-half], used[-half:]
        if min(last) > max(before) and statistics.median(last) > statistics.median(before) + STEP:
            return f"all of {last} KB is above all of {before} KB before"
    return None


EVENTS = ("move", "cut", "away", "swallowed", "weak", "restart")
USUAL_EVENTS = ("move", *EVENTS)  # a phone changes the network more often than anything else


class Relay:
    """The network of --relay: one port in front of one server, TCP and UDP. What was open when `lost` changed
    stays silent for good, as after a change of address."""

    delay = 0.02
    rate = None  # bytes a second in each direction of a connection

    def __init__(self, server_port):
        self.server_port, self.port = server_port, None
        self.lost, self.is_silent = 0, False
        self.heard = {}  # by connection: when the server last sent anything
        self.ended = {}  # by connection: when the server closed its side
        self.broken = {}  # by connection: when the server reset it
        self.opened = 0  # TCP connections of the client so far
        self.writers, self.tasks, self.paths = set(), set(), {}

    async def start(self):
        server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        self.port = server.sockets[0].getsockname()[1]
        relay = self

        class Phone(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, address):
                asyncio.ensure_future(relay.upward(self.transport, data, address))

        await asyncio.get_running_loop().create_datagram_endpoint(Phone, local_addr=("127.0.0.1", self.port))
        return self

    def cut(self):
        for writer in list(self.writers):
            writer.transport.abort()

    def move(self):
        self.lost += 1
        for transport, _ in self.paths.values():
            transport.close()
        self.paths.clear()  # to the server the phone comes from another port

    async def upward(self, phone, data, address):
        relay = self

        class World(asyncio.DatagramProtocol):
            def datagram_received(self, data, _):
                if not relay.is_silent:
                    asyncio.get_running_loop().call_later(relay.delay, phone.sendto, data, address)

        if address not in self.paths:
            transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(World, remote_addr=("127.0.0.1", self.server_port))
            if address in self.paths:
                transport.close()
            else:
                self.paths[address] = (transport, None)
        if not self.is_silent:
            asyncio.get_running_loop().call_later(self.delay, self.paths[address][0].sendto, data)

    async def serve(self, reader, writer):
        self.opened += 1
        number = self.opened
        lost, server, tasks = self.lost, None, []
        self.writers.add(writer)
        try:
            while self.is_silent and lost == self.lost:
                await asyncio.sleep(0.2)
            back, server = await asyncio.open_connection("127.0.0.1", self.server_port)
            self.writers.add(server)

            async def pump(source, sink):
                queue = asyncio.Queue(64)

                async def late():
                    while True:
                        at, data = await queue.get()
                        await asyncio.sleep(max(0, at - time.monotonic()))
                        while self.is_silent or lost != self.lost:
                            await asyncio.sleep(0.2)
                        if not data:
                            return sink.write_eof()
                        for at in range(0, len(data), 1000) if self.rate else ():
                            sink.write(data[at:at + 1000])
                            await asyncio.sleep(1000 / self.rate)
                            while lost != self.lost:
                                await asyncio.sleep(0.2)
                        if not self.rate:
                            sink.write(data)
                        await sink.drain()

                sending = asyncio.create_task(late())
                tasks.append(sending)
                data = b"-"
                while data:
                    try:
                        data = await source.read(65536)
                    except OSError:
                        if source is back:
                            self.broken[number] = time.monotonic()
                        raise
                    if source is back:
                        (self.heard if data else self.ended)[number] = time.monotonic()
                    await queue.put((time.monotonic() + self.delay, data))
                await sending

            tasks += [asyncio.create_task(pump(reader, server)), asyncio.create_task(pump(back, writer))]
            await asyncio.gather(*tasks[:2])
        except OSError:
            # The server has reset a connection whose network is gone: the client must not hear of it.
            while lost != self.lost and not (reader.at_eof() or reader.exception() or writer.is_closing()):
                await asyncio.sleep(0.2)
        finally:
            for task in tasks:
                task.cancel()
            for each in (writer, server):
                if each:
                    self.writers.discard(each)
                    each.transport.abort()


def at_world(text):
    """A configuration of lab/compat.py, made for one machine, with the server moved to the world."""
    for name in ("listen", "address", "server"):
        text = text.replace(f'"{name}": "127.0.0.1', f'"{name}": "{WORLD}')
    return text.replace('"loglevel": "info"', '"loglevel": "warning"').replace('"level": "info"', '"level": "warn"')


def link_to_world(link):
    if link.startswith("vmess://"):
        body = json.loads(base64.b64decode(link[8:]))
        return "vmess://" + base64.b64encode(json.dumps(body | {"add": WORLD}).encode()).decode()
    return link.replace("127.0.0.1:", f"{WORLD}:")


class Client:
    """One client program for the whole run, and what its applications saw."""

    def __init__(self, soak, core, kind, port):
        self.soak, self.core, self.kind, self.server_port = soak, core, kind, port
        self.name = f"{kind}/{core}"
        self.random = random.Random(f"{soak.options.seed} {kind}")  # the same load for both clients
        self.count = collections.Counter()
        self.calm = []      # failures that no event explains
        self.waits, self.missed = None, []  # (event, seconds without a message until the period ended)
        self.processor, self.spun = 0.0, []
        self.minutes = []   # (seconds, KB, descriptors) every minute, at work too
        self.heap = None    # at the end, with --heap: KB, KB after glibc gave back what it could, KB in use by the program
        self.sockets = []   # (when, what is held to the server) around the events
        self.passed = []    # when anything of the applications worked
        self.back = []      # (event, seconds until a message got through)
        self.quiet = []     # measurements with nothing open
        self.at_rest = []  # with --heap: what the client uses in the silence at the end, without servers and after new messages
        self.udp = {}       # UDP sockets that leave this machine, by inode: when first seen
        self.waited = []    # what worked after more than 3 s: (what, when it began, seconds)
        self.wire = {"connection": [], "syn": [], "hello": []}  # when the client sent them
        self.failed = []    # (what, when it began, seconds until the application knew, error)
        self.died = None

    async def start(self):
        folder, stand, listen = self.soak.folder / f"{self.kind}-{self.core}", self.soak.stand, compat.free_port()
        folder.mkdir()
        path, options = folder / "client.json", self.soak.options
        if self.core == "zray":
            link = compat.share_link(self.kind, self.server_port, "chrome", stand)
            path.write_text((link if options.relay else link_to_world(link)) + "\n")
            command = [options.zray, "run", "-links", path, "-listen", f"127.0.0.1:{listen}"]
            if self.kind == "tuic":  # its links have no pin
                command.append("-allow-unverified")
            if options.heap:  # glibc counts what its threads keep for later as in use: without that, growth is the program's own
                command = ["env", "GLIBC_TUNABLES=glibc.malloc.tcache_count=0", *command]
        else:
            hy2 = compat.is_hy2(self.kind)
            reference = compat.xray_client(self.kind, self.server_port, "chrome", listen, stand)
            if self.core == "xray-alive":  # what a link does not ask for: checks that the shared connection lives
                compat.check_connections(reference)
            text = json.dumps(compat.sing_box_client(self.kind, self.server_port, listen, stand) if hy2 else
                              reference)
            # Its own SOCKS listener stays where it is.
            if not options.relay:
                text = at_world(text).replace(f'"listen": "{WORLD}"', '"listen": "127.0.0.1"')
            text = text.replace('"loglevel": "info"', '"loglevel": "warning"').replace('"level": "info"', '"level": "warn"')
            path.write_text(text)
            command = [self.soak.sing_box, "run", "-c", path, "-D", folder] if hy2 else [options.xray, "run", "-c", path]
        self.process = await compat.Process("client", command, listen, folder).start()
        self.port = listen

    def holds(self):
        """Memory in KB, descriptors, sockets among them, threads."""
        if sys.platform == "darwin":
            pid = self.process.child.pid
            files = [x.split() for x in run("lsof", "-nP", "-a", "-p", pid, "-d", "0-65535").splitlines()[1:]]
            return {"rss": int(run("ps", "-o", "rss=", "-p", pid)), "fds": len(files),
                    "sockets": sum(x[4] in ("IPv4", "IPv6") for x in files), "threads": len(run("ps", "-M", "-p", pid).splitlines()) - 1}
        place = pathlib.Path(f"/proc/{self.process.child.pid}")
        status = dict(line.split(":", 1) for line in (place / "status").read_text().splitlines() if ":" in line)
        links = []
        for entry in os.scandir(place / "fd"):
            try:
                links.append(os.readlink(entry.path))
            except OSError:
                pass
        return {"rss": int(status["VmRSS"].split()[0]), "fds": len(links),
                "sockets": sum(x.startswith("socket:") for x in links), "threads": int(status["Threads"])}

    def udp_sockets(self):
        """UDP sockets towards the network now, (port, seconds since first seen). QUIC runs over them; how many
        streams it has inside is not to be seen from here, only that no application has anything open."""
        if sys.platform == "darwin":
            return []
        held = set()
        for entry in os.scandir(f"/proc/{self.process.child.pid}/fd"):
            try:
                held.add(os.readlink(entry.path).removeprefix("socket:[").removesuffix("]"))
            except OSError:
                pass
        now, seen = self.soak.now(), {}
        for name in ("udp", "udp6"):
            for line in pathlib.Path(f"/proc/net/{name}").read_text().splitlines()[1:]:
                field = line.split()
                address, port = field[1].split(":")
                if field[9] in held and address != "0100007F":  # not the SOCKS side, 127.0.0.1
                    seen[field[9]] = int(port, 16)
        self.udp = {inode: self.udp.get(inode, now) for inode in seen}
        return sorted((port, round(now - self.udp[inode])) for inode, port in seen.items())

    def is_alive(self):
        if self.died is None and self.process.child.poll() is not None:
            self.died = f"exit code {self.process.child.poll()} after {self.soak.now() / 3600:.2f} h: {self.process.tail(1500)}"
            print(f"DIED {self.name}: {self.died}", flush=True)
        return self.died is None

    # What applications do.

    async def open(self, command=1, target=None):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            writer.write(b"\x05\x01\x00")
            await reader.readexactly(2)
            writer.write(bytes([5, command, 0, 1, 127, 0, 0, 1]) + (self.soak.stand.echo_port if target is None else target).to_bytes(2, "big"))
            answer = await reader.readexactly(10)
            if answer[1]:
                raise compat.Failed(f"SOCKS answer {answer[1]}")
        except BaseException:
            writer.transport.abort()
            raise
        return reader, writer, int.from_bytes(answer[8:], "big")

    @staticmethod
    async def message(reader, writer, size):
        data = random.randbytes(size)
        writer.write(data)
        if await reader.readexactly(size) != data:
            raise compat.Failed("other bytes came back")

    async def judged(self, what, work, limit=PATIENCE, opened=None):
        """One thing an application does; whether it worked."""
        try:
            await self.soak.may_work()
        except asyncio.CancelledError:
            work.close()
            raise
        began = self.soak.now()
        opened = began if opened is None else opened
        try:
            await asyncio.wait_for(work, limit)
            self.count[what] += 1
            self.passed.append(round(self.soak.now(), 1))
            if self.soak.now() - began > 3:
                self.waited.append((what, round(began, 1), round(self.soak.now() - began, 2)))
            return True
        except (OSError, TimeoutError, asyncio.IncompleteReadError, compat.Failed) as error:
            self.count[f"{what} failed"] += 1
            self.failed.append((what, round(began, 1), round(self.soak.now() - began, 2), type(error).__name__))
            if "other bytes" in str(error) or self.soak.is_calm_since(opened):
                self.count[f"{what} failed in calm"] += 1
                self.calm.append(f"{self.soak.now():.0f} s, {what}, open for {self.soak.now() - opened:.0f} s: "
                                 f"{type(error).__name__} {error}"[:200])
            return False

    async def talk(self):
        """A connection that lives for minutes, a message now and then."""
        while True:
            opened, streams = self.soak.now(), []

            async def begin():
                streams.extend((await self.open())[:2])
                await self.message(*streams, 100)

            try:
                works = await self.judged("talk", begin())
                until = opened + self.random.uniform(20, 600)
                while works and self.soak.now() < until:
                    await asyncio.sleep(self.random.uniform(0.5, 15))
                    works = await self.judged("talk", self.message(*streams, self.random.randint(1, 3000)), opened=opened)
            finally:
                if streams:
                    streams[1].transport.abort() if self.random.random() < 0.3 else streams[1].close()
            await asyncio.sleep(1)

    async def silence(self):
        """Says nothing for minutes, then expects an answer."""
        while True:
            opened, streams = self.soak.now(), []

            async def begin():
                streams.extend((await self.open())[:2])
                await self.message(*streams, 100)

            try:
                if await self.judged("silence", begin()):
                    await asyncio.sleep(self.random.uniform(60, 360))
                    await self.judged("silence", self.message(*streams, 100), opened=opened)
            finally:
                if streams:
                    streams[1].close()
            await asyncio.sleep(1)

    async def load(self):
        """A megabyte there and back at once."""
        async def once(size):
            reader, writer, _ = await self.open()
            data = random.randbytes(size)

            async def send():
                for place in range(0, size, 50_000):
                    writer.write(data[place:place + 50_000])
                    await writer.drain()

            sending = asyncio.create_task(send())
            try:
                if await reader.readexactly(size) != data:
                    raise compat.Failed("other bytes came back")
                await sending
            finally:
                sending.cancel()
                writer.close()

        while True:
            await self.judged("load", once(self.random.randint(200_000, 1_500_000)), 60)
            await self.rest(15, 45)

    async def churn(self):
        """Many short connections, some torn in the middle, some to a port where nobody listens."""
        async def short():
            reader, writer, _ = await self.open()
            try:
                await self.message(reader, writer, self.random.randint(1, 20_000))
            finally:
                writer.close()

        async def torn():
            _, writer, _ = await self.open()
            writer.write(bytes(self.random.randint(1, 300_000)))
            await asyncio.sleep(self.random.uniform(0, 0.1))
            writer.transport.abort()

        async def half():
            reader, writer, _ = await self.open()
            try:
                writer.write(bytes(50_000))
                writer.write_eof()
                await reader.readexactly(50_000)
            finally:
                writer.close()

        async def nobody():
            """An error or an end, not silence."""
            try:
                reader, writer, _ = await self.open(target=9)
            except (compat.Failed, asyncio.IncompleteReadError, ConnectionError):
                return
            try:
                writer.write(b"x")
                await reader.read(1)
            except ConnectionError:
                pass
            finally:
                writer.close()

        while True:
            name, work = self.random.choice([("short", short)] * 5 + [("torn", torn), ("half", half), ("nobody", nobody)])
            await self.judged(name, work())
            await self.rest(0.5, 4)

    async def datagrams(self):
        """An association for some packets of a call. Lost ones are counted, not judged: UDP may lose."""
        head = b"\0\0\0\x01\x7f\0\0\x01" + self.soak.stand.udp_port.to_bytes(2, "big")

        async def once():
            _, control, relay = await self.open(3, 0)
            transport = None
            try:
                transport, inbox = await asyncio.get_running_loop().create_datagram_endpoint(
                    compat.Inbox, remote_addr=("127.0.0.1", relay))
                sent, got = self.random.randint(5, 40), 0
                for _ in range(sent):
                    transport.sendto(head + random.randbytes(160))
                    await asyncio.sleep(0.02)
                try:
                    async with asyncio.timeout(3):
                        while got < sent:
                            await inbox.queue.get()
                            got += 1
                except TimeoutError:
                    pass
                self.count["packets"] += sent
                self.count["packets lost"] += sent - got
                if not got:
                    raise compat.Failed("no packet came back")
            finally:
                if transport:
                    transport.close()
                control.close()

        while True:
            await self.judged("udp", once())
            await self.rest(3, 12)

    async def until_a_message(self, event, limit=180):
        """An application that waits 5 s for its message and tries again after a second."""
        began = self.soak.now()
        while self.soak.now() - began < limit and self.is_alive():
            async def once():
                reader, writer, _ = await self.open()
                try:
                    await self.message(reader, writer, 100)
                finally:
                    writer.close()
            try:
                self.waits = (event, began)
                await asyncio.wait_for(once(), 5)
                self.waits = None
                self.back.append((event, round(self.soak.now() - began, 1)))
                return
            except (OSError, TimeoutError, asyncio.IncompleteReadError, compat.Failed):
                await asyncio.sleep(1)
        self.waits = None
        self.back.append((event, limit))

    async def rest(self, least, most):
        await asyncio.sleep(self.random.uniform(least, most) * self.soak.options.pace)

    def applications(self):
        return [self.talk(), self.talk(), self.talk(), self.silence(), self.load(), self.churn(), self.churn(), self.datagrams()]


class Soak:
    def __init__(self, options, folder):
        self.options, self.folder = options, folder
        self.random = random.Random(options.seed)
        self.started = time.monotonic()
        self.trouble_until, self.trouble = 0.0, False  # the last event's end; whether one goes on
        self.last_event = -1e9
        self.events = collections.Counter()
        self.timeline = []  # event, its beginning and end on the clock of `failed`
        self.phone = 0
        self.clients, self.servers = [], []
        self.stopping = asyncio.Event()

    def now(self):
        return time.monotonic() - self.started

    async def may_work(self):
        """While the file of --pause exists nothing new is done; what is open stays open."""
        while any(map(os.path.exists, self.options.pause)):
            await asyncio.sleep(2)

    def is_calm_since(self, opened):
        return not self.trouble and opened > self.trouble_until + 30

    async def prepare(self):
        self.stand = types.SimpleNamespace(**json.loads((self.folder / "stand.json").read_text()))
        self.stand.site = lambda kind: self.stand.new_site if kind.endswith("-pq") else self.stand.old_site
        ports = {kind: compat.free_port() if self.options.relay else 20001 + n for n, kind in enumerate(self.options.link)}
        groups = collections.defaultdict(dict)
        for kind, port in ports.items():  # the Hysteria server has one listener
            groups[server_of(kind), kind if compat.is_hy2(kind) else ""][kind] = port
        for n, ((name, _), group) in enumerate(groups.items()):
            server = self.programs[name]
            config, command = compat.FAMILIES[server["family"]]
            place = self.folder / f"server-{n}"
            place.mkdir()
            path = place / "server.json"
            text, run_it = json.dumps(config(group, self.stand)), command(server["program"], path, place)
            path.write_text(text.replace('"loglevel": "info"', '"loglevel": "warning"') if self.options.relay else at_world(text))
            self.servers.append(compat.Process("server", run_it if self.options.relay else in_world(*run_it), None, place))
        await asyncio.gather(*(server.start() for server in self.servers))
        self.relays = []
        if self.options.relay:
            self.relays = await asyncio.gather(*(Relay(port).start() for port in ports.values()))
            ports = {kind: relay.port for kind, relay in zip(ports, self.relays)}
        self.clients = [Client(self, core, kind, port) for kind, port in ports.items() for core in self.options.core]
        await asyncio.gather(*(client.start() for client in self.clients))

    # Events.

    def shape(self, spec):
        for relay in self.relays:
            relay.is_silent, relay.delay = "100%" in spec, 0.15 if "150ms" in spec else 0.02
        if not self.relays:
            netem(spec)

    async def move(self):
        """Another network: the old address is gone, open connections hang."""
        if self.relays:
            return [relay.move() for relay in self.relays]
        old, self.phone = PHONES[self.phone], (self.phone + 1) % len(PHONES)
        run("ip", "address", "del", f"{old}/24", "dev", "soak-phone")
        await asyncio.sleep(self.random.choice([0, 0, 3]))
        run("ip", "address", "add", f"{PHONES[self.phone]}/24", "dev", "soak-phone")

    async def cut(self):
        """Open connections die, nothing else changes."""
        if self.relays:
            return [relay.cut() for relay in self.relays]
        run("ss", "-K", "dst", WORLD, check=False)

    async def away(self):
        """No network at all for a while, as in a lift."""
        if self.relays:
            await self.swallowed()
            return await self.move()
        run("ip", "link", "set", "soak-phone", "down")
        await asyncio.sleep(self.random.uniform(5, 40))
        run("ip", "link", "set", "soak-phone", "up")

    async def swallowed(self):
        """The network looks fine and carries nothing."""
        self.shape("loss 100%")
        await asyncio.sleep(self.random.uniform(5, 60))
        self.shape(USUAL)

    async def weak(self):
        self.shape("delay 150ms 40ms loss 5% limit 20000")
        await asyncio.sleep(self.random.uniform(20, 60))
        self.shape(USUAL)

    async def restart(self):
        for server in self.servers:
            server.stop()
        await asyncio.sleep(self.random.uniform(0, 10))
        await asyncio.gather(*(server.start() for server in self.servers))

    async def watch_the_wire(self):
        """Counts what a network sees of every client: new connections, SYN packets with repeated ones, ClientHello."""
        payload = "((tcp[12:1]&0xf0)>>2)"
        watcher = await asyncio.create_subprocess_exec(
            "tcpdump", "-i", "soak-phone", "-n", "-l", "--immediate-mode", "-Q", "out",
            f"tcp[tcpflags]&(tcp-syn|tcp-ack)=tcp-syn or (tcp[{payload}:1]=0x16 and tcp[{payload}+5:1]=1)",
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        owners = {}
        try:
            while line := (await watcher.stdout.readline()).decode():
                found = re.search(r"IP [\d.]+\.(\d+) > [\d.]+: Flags \[(\S+)\]", line)
                if not found:
                    continue
                port, is_syn = int(found[1]), found[2].startswith("S")
                if is_syn and (port not in owners or self.now() - owners[port][1] > 150):
                    owners[port] = (self.owner(port), self.now())
                    if owners[port][0]:
                        owners[port][0].wire["connection"].append(round(self.now(), 1))
                client = owners.get(port, (None,))[0]
                if client:
                    client.wire["syn" if is_syn else "hello"].append(round(self.now(), 1))
                elif is_syn:
                    self.events["connections of nobody"] += 1
        finally:
            if watcher.returncode is None:
                watcher.kill()

    async def watch_the_sockets(self):
        """What this client holds to its server during an event and 20 s after it: port, TCP state, bytes not yet
        acknowledged, repeats. Every half a second, written down when it changes."""
        names = dict(zip(("01", "02", "03", "04", "05", "06", "07", "08", "09", "0B"),
                         "ESTAB SYN-SENT SYN-RECV FIN-WAIT-1 FIN-WAIT-2 TIME-WAIT CLOSE CLOSE-WAIT LAST-ACK CLOSING".split()))
        while True:
            await asyncio.sleep(0.5)
            if not self.trouble and self.now() > self.trouble_until + 20:
                continue
            table = [line.split() for line in pathlib.Path("/proc/net/tcp").read_text().splitlines()[1:]]
            for client in self.clients:
                if client.core != "zray" or not client.is_alive():
                    continue
                held = set()
                for entry in os.scandir(f"/proc/{client.process.child.pid}/fd"):
                    try:
                        held.add(os.readlink(entry.path).removeprefix("socket:[").removesuffix("]"))
                    except OSError:
                        continue
                seen = "; ".join(sorted(f"{int(x[1].split(':')[1], 16)} {names.get(x[3], x[3])} {int(x[4].split(':')[0], 16)} r{int(x[6], 16)}"
                                        for x in table if x[9] in held and int(x[2].split(":")[1], 16) == client.server_port))
                if not client.sockets or client.sockets[-1][1] != seen:
                    client.sockets.append((round(self.now(), 1), seen))

    def owner(self, port):
        for line in pathlib.Path("/proc/net/tcp").read_text().splitlines()[1:]:
            field = line.split()
            if int(field[1].split(":")[1], 16) == port and field[2].split(":")[1] != "0000":
                name = f"socket:[{field[9]}]"
                for client in self.clients:
                    try:
                        if any(os.readlink(x.path) == name for x in os.scandir(f"/proc/{client.process.child.pid}/fd")):
                            return client
                    except OSError:
                        continue
        return None

    async def breaking(self):
        while True:
            apart = self.options.apart
            await asyncio.sleep(self.random.uniform(apart or 45, apart + 40 if apart else 150))
            await self.may_work()
            if apart and self.now() + apart + 60 > self.until:  # an event lasts up to 60 s
                return await asyncio.sleep(3600)
            event = self.random.choice([getattr(self, name) for name in self.options.event or USUAL_EVENTS])
            began = self.now()
            self.events[event.__name__] += 1  # also one that the end of the period stops halfway
            self.trouble = True
            try:
                await event()
            finally:
                self.trouble, self.trouble_until = False, self.now()
                self.timeline.append((event.__name__, round(began, 2), round(self.now(), 2)))
            await asyncio.gather(*(client.until_a_message(event.__name__) for client in self.clients))

    def spent(self):
        """Seconds of the processor by client since its start."""
        alive = {client: client.process.child.pid for client in self.clients if client.is_alive()}
        if sys.platform != "darwin":
            ticks = {c: pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split() for c, pid in alive.items()}
            return {c: (int(x[11]) + int(x[12])) / os.sysconf("SC_CLK_TCK") for c, x in ticks.items()}
        told = dict(line.split() for line in run("ps", "-o", "pid=,time=", "-p", ",".join(map(str, alive.values()))).splitlines())
        return {c: sum(float(x) * 60 ** n for n, x in enumerate(reversed(told[str(pid)].split(":")))) for c, pid in alive.items() if str(pid) in told}

    async def watch_the_processor(self):
        """A client that runs in circles does its work all the same, only the processor tells."""
        before = self.spent()
        while True:
            began = self.now()
            await asyncio.sleep(30 if sys.platform == "darwin" else 5)
            after = self.spent()
            for client in after:
                if self.options.heap and client.core == "zray" and client.is_alive():
                    client.udp_sockets()  # so that their age is known to 5 s
                if client.is_alive() and (not client.minutes or self.now() - client.minutes[-1][0] >= 60):
                    holds = client.holds()
                    client.minutes.append((round(self.now()), holds["rss"], holds["fds"]))
            for client, seconds in after.items():
                client.processor = seconds
                if (used := seconds - before.get(client, seconds)) > SPINS:
                    client.spun.append((round(began, 1), round(self.now(), 1), round(used, 1)))
            before = after

    async def period(self, seconds):
        """Work, then silence, then what is still held."""
        tasks = [asyncio.create_task(work) for client in self.clients if client.is_alive() for work in client.applications()]
        self.until = self.now() + seconds
        tasks += [asyncio.create_task(self.breaking()), asyncio.create_task(self.watch_the_processor())]
        done, _ = await asyncio.wait([*tasks, stop := asyncio.create_task(self.stopping.wait())], timeout=seconds,
                                     return_when=asyncio.FIRST_EXCEPTION)
        for task in done - {stop}:
            print("STAND", repr(task.exception()), flush=True)
            self.events["mistakes of the stand"] += 1
        busy = {client: client.holds() for client in self.clients if client.is_alive()}
        for client in self.clients:
            if client.waits:  # not back when the period ended
                client.missed.append((client.waits[0], round(self.now() - client.waits[1], 1)))
                client.waits = None
        for task in [*tasks, stop]:
            task.cancel()
        await asyncio.gather(*tasks, stop, return_exceptions=True)
        self.shape(USUAL)
        if not self.relays:
            run("ip", "link", "set", "soak-phone", "up")
        if not self.relays and not run("ip", "-4", "-o", "address", "show", "dev", "soak-phone").strip():
            run("ip", "address", "add", f"{PHONES[self.phone]}/24", "dev", "soak-phone")
        self.trouble_until = self.now()  # what was cancelled halfway
        await asyncio.gather(*(server.start() for server in self.servers if server.child is None))
        await asyncio.sleep(min(SETTLE, seconds))
        for client in self.clients:
            if client.is_alive():
                client.quiet.append({"at": round(self.now())} | client.holds() | {"busy_rss": busy[client]["rss"], "busy_fds": busy[client]["fds"]} if client in busy
                                    else {"at": round(self.now())} | client.holds())
        if self.options.heap:  # after every measurement, so that asking changes none of them
            for client in self.clients:
                if client.core == "zray" and client.is_alive():
                    client.quiet[-1]["udp"] = client.udp_sockets()
                    client.quiet[-1]["used"] = await self.ask_the_heap(client, trim=False)
        self.save()

    def save(self):
        out = pathlib.Path(self.options.out)
        body = {client.name: {"count": client.count, "back": client.back, "missed": client.missed, "passed": client.passed, "sockets": client.sockets, "quiet": client.quiet, "calm": client.calm, "failed": client.failed, "waited": client.waited, "wire": client.wire, "died": client.died,
                              "processor": client.processor, "spun": client.spun, "minutes": client.minutes, "heap": client.heap, "at_rest": client.at_rest}
                for client in self.clients}
        (out / "soak.json").write_text(json.dumps({"hours": self.now() / 3600, "seed": self.options.seed, "events": self.events, "timeline": self.timeline, "clients": body}))
        (out / "soak.md").write_text(self.report()[0] + "\n")
        line = "  ".join(f"{c.name} {c.quiet[-1]['rss'] // 1024}M {c.quiet[-1]['fds']}fd" for c in self.clients if c.quiet)
        print(f"{self.now() / 3600:5.2f} h, {sum(self.events.values())} events: {line}", flush=True)

    def report(self):
        lines = [f"{self.now() / 3600:.2f} h, seed {self.options.seed}, events: " + ", ".join(f"{k} {v}" for k, v in sorted(self.events.items())), "",
                 "Memory and descriptors with nothing open, from the third measurement to the last; back: seconds until a message after an event.", "",
                 "| link | client | memory, MB | most when busy | descriptors | most when quiet | most when busy | back: median | worst | done | failed | median seconds to fail | failed in calm | packets lost | processor, s | busy without a pause |",
                 "|---" * 16 + "|"]
        mend, notes = [], []
        calm = {client.name: len(client.calm) for client in self.clients}
        for c in self.clients:
            quiet, seconds = c.quiet[2:] or c.quiet, [x[1] for x in c.back]
            failed = sum(v for k, v in c.count.items() if k.endswith(" failed"))
            done = sum(v for k, v in c.count.items() if "failed" not in k and "packets" not in k)
            lost = c.count["packets lost"] / c.count["packets"] if c.count["packets"] else 0
            if quiet:
                first, last = quiet[0], quiet[-1]
                lines.append(f"| {c.kind} | {c.core} | {first['rss'] / 1024:.1f} → {last['rss'] / 1024:.1f} | {max(q.get('busy_rss', 0) for q in quiet) / 1024:.1f} "
                             f"| {first['fds']} → {last['fds']} | {max(q['fds'] for q in c.quiet)} | {max(q.get('busy_fds', 0) for q in quiet)} | {round(statistics.median(seconds), 1) if seconds else ''} "
                             f"| {max(seconds, default='')} | {done} | {failed} | {round(statistics.median(x[2] for x in c.failed), 1) if c.failed else ''} | {len(c.calm)} | {lost:.1%} | {c.processor:.0f} | {len(c.spun)} |")
            if c.core != "zray":
                continue
            if c.died:
                mend.append(f"{c.name} died, {c.died}")
            if c.spun:
                mend.append(f"{c.name} kept a processor busy (from, to, seconds of it): {c.spun[:5]}")
            if late := [x for x in c.back if x[1] > BACK_WITHIN]:
                mend.append(f"{c.name} came back late: {late[:5]}")
            if quiet and (most := max(q["sockets"] for q in quiet)) > HELD:
                mend.append(f"{c.name} holds {most} sockets {SETTLE} s after the applications closed everything")
            if len(quiet) >= 6:
                early, end = ({key: statistics.median(q[key] for q in part) for key in ("rss", "fds")} for part in (quiet[:3], quiet[-3:]))
                if end["fds"] > early["fds"] + 5:
                    mend.append(f"{c.name} keeps descriptors: {early['fds']} → {end['fds']}")
                if end["rss"] > early["rss"] * 1.25 + 4096:
                    mend.append(f"{c.name} grows: {early['rss'] / 1024:.1f} → {end['rss'] / 1024:.1f} MB")
            used = [q["used"] for q in c.quiet if isinstance(q.get("used"), int)]
            if self.options.heap and len(used) < len(c.quiet):
                mend.append(f"{c.name}: the heap was not measured, {[q.get('used') for q in c.quiet if not isinstance(q.get('used'), int)][:2]}")
            if why := grows(used):
                mend.append(f"{c.name} itself uses more and more: {why}")
            if used:
                ends = c.quiet[-8:]
                known = [(q["at"] / 3600, q["used"]) for q in ends if isinstance(q.get("used"), int)]
                slope = f", {statistics.linear_regression(*zip(*known)).slope:+.0f} KB an hour" if len(known) > 2 else ""
                notes.append(f"{c.name}: the program itself uses {used[2:][0] if used[2:] else used[0]} → {used[-1]} KB; in the last {len(ends)} measurements "
                             f"{min(used[-8:])} to {max(used[-8:])} KB{slope}, the whole process {min(q['rss'] for q in ends) / 1024:.1f} to {max(q['rss'] for q in ends) / 1024:.1f} MB")
                if any(q.get("udp") for q in ends):
                    notes.append(f"{c.name}: KB in use with (port, age in s) of every UDP socket: " + "; ".join(f"{q.get('used')} {q.get('udp')}" for q in ends))
                if c.at_rest:
                    told = {when: ", ".join(f"{x['used']} KB {x['udp'] or ''}".strip() for x in c.at_rest if x["when"] == when) for when in ("silence", "closed", "message")}
                    notes.append(f"{c.name}: every minute of the silence at the end {told['silence']}; without servers for {', '.join(map(str, CLOSED))} s, then {self.options.closings} times for "
                                 f"{CLOSED[0]} s: {told['closed']}; after each message in between: {told['message']}; the first measurement was {used[0]} KB")
            if any("other bytes" in x for x in c.calm):
                mend.append(f"{c.name}: other bytes came back")
            if len(c.calm) > calm.get(f"{c.kind}/xray", 0) + 2:
                mend.append(f"{c.name} failed in calm {len(c.calm)} times, the reference {calm.get(f'{c.kind}/xray', 'was not run')}")
        lines += ["", *notes] if notes else []
        for c in self.clients:
            if c.calm:
                lines += ["", f"{c.name} in calm: " + "; ".join(c.calm[:6])]
        return "\n".join(lines), mend

    async def ask_the_heap(self, client, trim=True):
        """Memory now, once glibc gave back what it could, and what the program itself has not freed, KB.
        Without `trim` only the last of them, and glibc keeps what it has."""
        def used():
            return [int(line.split("=")[1]) // 1024 for line in client.process.log.read_text(errors="replace").splitlines()
                    if line.startswith("in use bytes")]

        known, before = len(used()), client.holds()["rss"]
        call = ["gdb", "-p", str(client.process.child.pid), "-batch", *(["-ex", "call (int)malloc_trim(0)"] if trim else []),
                "-ex", "call (void)malloc_stats()"]
        try:
            done = await asyncio.to_thread(subprocess.run, call, capture_output=True, text=True, timeout=90)
        except (OSError, subprocess.TimeoutExpired) as error:
            return f"failed: {error!r}"
        if trim and "$1 = " not in done.stdout or len(used()) == known:
            return f"failed: {done.stderr.strip()[-200:]}"
        if trim:
            await asyncio.sleep(1)
        return [before, client.holds()["rss"], used()[-1]] if trim else used()[-1]

    async def measure_at(self, when, moment):
        """Every client at once, as soon as the clock says `moment`."""
        async def one(client):
            client.at_rest.append({"when": when, "at": round(self.now())} | client.holds()
                                  | {"udp": client.udp_sockets(), "used": await self.ask_the_heap(client, trim=False)})
        await asyncio.sleep(moment - self.now())
        await asyncio.gather(*(one(client) for client in self.clients if client.core == "zray" and client.is_alive()))
        self.save()

    async def the_end(self):
        """No application any more: what goes with the silence, with the connection, and what adds up."""
        began = self.now()
        for minute in range(1, max(1, round(self.options.rest)) + 1):
            await self.measure_at("silence", began + minute * 60)
        for n in range(self.options.closings + 1):
            if n:
                await asyncio.gather(*(server.start() for server in self.servers))
                await asyncio.gather(*(c.until_a_message("the end") for c in self.clients if c.core == "zray" and c.is_alive()))
                await self.measure_at("message", self.now())
            for server in self.servers:
                server.stop()
            gone = self.now()
            for seconds in CLOSED[:1] if n else CLOSED:
                await self.measure_at("closed", gone + seconds)

    async def work(self):
        for name in (signal.SIGTERM, signal.SIGINT):
            asyncio.get_running_loop().add_signal_handler(name, self.stopping.set)
        await self.prepare()
        watching = asyncio.create_task(self.watch_the_wire()) if self.options.wire else None
        sockets = asyncio.create_task(self.watch_the_sockets()) if self.options.wire else None
        end = self.now() + self.options.hours * 3600
        while not self.stopping.is_set() and end - self.now() > 60 and any(c.is_alive() for c in self.clients if c.core == "zray"):
            await self.period(max(30, min(self.options.quiet * 60, end - self.now()) - SETTLE))
            if self.events["mistakes of the stand"] and all(len(c.quiet) < 2 for c in self.clients):
                print("the stand itself is broken: nothing to measure", flush=True)
                return True
        if watching:
            if watching.done():
                print("nobody watched the wire:", watching.exception(), flush=True)
            if sockets.done():
                print("nobody watched the sockets:", sockets.exception(), flush=True)
            watching.cancel()
            sockets.cancel()
        if self.options.heap:
            await self.the_end()
            for client in self.clients:
                if client.core == "zray" and client.is_alive():
                    client.heap = await self.ask_the_heap(client)
                    print(f"{client.name}: held, after malloc_trim, in use, KB: {client.heap}", flush=True)
            self.save()
        table, mend = self.report()
        print(f"\n{table}\n\n{len(mend)} to mend\n" + "\n".join(mend), flush=True)
        return bool(mend) or bool(self.events["mistakes of the stand"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--zray", type=os.path.abspath)
    parser.add_argument("--xray", type=os.path.abspath)
    parser.add_argument("--link", action="append", choices=LINKS, help="only this link")
    parser.add_argument("--core", action="append", choices=["zray", "xray", "xray-alive"],
                        help="only this client; `xray` is the reference, `xray-alive` the same with checks of its shared connections every 10 s")
    parser.add_argument("--hours", type=float, default=5)
    parser.add_argument("--quiet", type=float, default=15, help="minutes between measurements")
    parser.add_argument("--rest", type=float, default=30, help="with --heap: minutes of silence at the end")
    parser.add_argument("--closings", type=int, default=3, help="with --heap: how often a new connection is made and closed after that")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--out", type=os.path.abspath, default=os.getcwd())
    parser.add_argument("--cache", default=os.path.expanduser("~/.cache/zray-compat"))
    parser.add_argument("--pause", metavar="FILE", action="append", default=[], help="no work while this file exists; may be given twice")
    parser.add_argument("--event", action="append", choices=EVENTS, help="only these; twice is twice as often")
    parser.add_argument("--pace", type=float, default=1.0, help="longer rests between the applications' tasks: less load")
    parser.add_argument("--apart", type=float, default=0, help="at least so many seconds from an event to the next and to the end of the period")
    parser.add_argument("--heap", action="store_true", help="how much of the memory the program uses, in every quiet minute, and at the end how much glibc keeps (gdb)")
    parser.add_argument("--wire", action="store_true", help="count connections and handshakes of every client (tcpdump)")
    parser.add_argument("--relay", action="store_true", help="no namespaces: a relay in this process breaks the network")
    parser.add_argument("--local", action="append", default=[], metavar="ID=PATH", help="a server at hand, by its id in servers.json")
    parser.add_argument("--world", type=pathlib.Path, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.world:
        return asyncio.run(world(options.world))
    began = time.monotonic()
    options.core = options.core or ["zray", "xray"]
    options.link = options.link or [x for x in LINKS if x != "tuic" or options.core == ["zray"]]
    if "tuic" in options.link and options.core != ["zray"]:
        parser.error("tuic: only with --core zray")
    cache = pathlib.Path(options.cache)
    cache.mkdir(parents=True, exist_ok=True)
    os.makedirs(options.out, exist_ok=True)
    known = {x["id"]: x for x in json.loads((compat.HERE / "servers.json").read_text())}
    names = {server_of(kind) for kind in options.link}
    if "xray" in options.core and any(map(compat.is_hy2, options.link)):
        names.add(SING_BOX)
    local = dict(item.split("=", 1) for item in options.local)
    programs = {name: known[name] | {"program": local.get(name) or compat.fetch(known[name], cache)} for name in names}
    with tempfile.TemporaryDirectory(prefix="zray-soak-") as folder:
        folder = pathlib.Path(folder)
        helper = [sys.executable, "-I", os.path.abspath(__file__), "--world", folder]
        if not options.relay:
            network_up()
            helper = in_world(*helper)
        helper = subprocess.Popen(helper)
        soak = None
        try:
            for _ in range(200):
                if (folder / "stand.json").exists():
                    break
                time.sleep(0.05)
            if not options.relay:
                with open("/run/netns/soak-phone", "rb") as phone:
                    os.setns(phone.fileno(), os.CLONE_NEWNET)  # from here on this process is the phone

            async def everything():
                nonlocal soak
                soak = Soak(options, folder)
                soak.programs = programs
                soak.sing_box = programs[SING_BOX]["program"] if SING_BOX in programs else None
                return await soak.work()

            return asyncio.run(everything())
        finally:
            for process in [*(c.process for c in soak.clients if hasattr(c, "process")), *soak.servers] if soak else []:
                process.stop()
            helper.kill()
            helper.wait()
            used = os.times()
            print(f"processor: {used.user + used.system:.0f} s here, {used.children_user + used.children_system:.0f} s in clients and servers, "
                  f"of {time.monotonic() - began:.0f} s", flush=True)
            if not options.relay:
                network_down()


if __name__ == "__main__":
    sys.exit(main())
