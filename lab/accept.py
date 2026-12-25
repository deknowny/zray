"""What a VLESS server does with good, bad, slow and interrupted clients.

    python3 -I lab/accept.py --xray PATH [--twice] [--only TEXT] [--record FILE [--ours PATH]]
    python3 -I lab/accept.py --ours PATH --show [--only TEXT]

Plays both the client and the target, so every byte and every end is seen from both sides. The
server is a black box: an official release, started here. Everything stays on 127.0.0.1 and ::1.

The cases run side by side, each with a limit of its own. How another program behaves is not for public
logs: the output says only whether the lab worked, and names a case only if the lab failed in it.
`--record FILE` writes what was seen to a private file, and then the output also tells what went not as
expected and, with `--twice`, what does not repeat. Exit code: 0 the lab worked, 2 it did not.

`--ours PATH --show` runs only our own server (`crates/server-tokio/examples/lab.rs`) and prints what
it did, as JSON by cases. With `--record`, `--ours PATH` tells in which cases it does the same as the
other program: that is private too. Our server asks the system for names, so the machine has to know
v4.example as 127.0.0.1 and v6.example as ::1.
"""
import argparse
import asyncio
import contextlib
import json
import os
import re
import resource
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

if sys.version_info < (3, 11):
    print("the lab needs Python 3.11")
    sys.exit(2)

USER = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358"
ROUTED = "3f9d2b61-7c05-1234-b1d4-6a7e90c2f358"
STRANGER = "00000000-7c05-4e8a-b1d4-6a7e90c2f358"
VISION = b"\x0a\x10xtls-rprx-vision"
TCP, UDP, MUX = 1, 2, 3
OPENING, ONGOING, ENDING, IDLING = 1, 2, 3, 4
DATA, FAILED = 1, 2
# Longer than any wait a server is known to have by default, except for idle connections.
LONG = 20
PUMP = 16 * 1024 * 1024
# New connections while the list of users changes.
ENOUGH = 100
KEPT = 1024 * 1024
# All cases together hold some hundreds of sockets.
FILES = 4096


# --- bytes -------------------------------------------------------------------------------------

def uuid(text):
    return bytes.fromhex(text.replace("-", ""))


def numbered(number):
    return f"{number:08x}-1111-4e8a-b1d4-6a7e90c2f358"


def address(host, port):
    out = struct.pack(">H", port)
    with contextlib.suppress(OSError, ValueError):
        return out + b"\x01" + socket.inet_pton(socket.AF_INET, host)
    with contextlib.suppress(OSError, ValueError):
        return out + b"\x03" + socket.inet_pton(socket.AF_INET6, host)
    return out + b"\x02" + bytes([len(host)]) + host.encode()


def request(command, target=None, user=USER, extras=b"", version=0):
    out = bytes([version]) + uuid(user) + bytes([len(extras)]) + extras + bytes([command])
    return out + (address(*target) if target else b"")


def sized(data):
    return struct.pack(">H", len(data)) + data


def frame(session, state, target=None, network=TCP, data=None, options=0, resume=b""):
    about = struct.pack(">HBB", session, state, options | (DATA if data is not None else 0))
    if target:
        about += bytes([network]) + address(*target) + resume
    return sized(about) + (sized(data) if data is not None else b"")


def frames(data):
    """Complete frames behind the answer's header: (session, state, options, addressed, data)."""
    out, at = [], 2 + data[1] if len(data) > 1 else len(data)
    while len(data) >= at + 2:
        end = at + 2 + int.from_bytes(data[at:at + 2], "big")
        if len(data) < end or end - at < 6:
            break
        session, state, options = struct.unpack_from(">HBB", data, at + 2)
        addressed, payload = data[at + 6:end], b""
        if options & DATA:
            if len(data) < end + 2:
                break
            start = end + 2
            end = start + int.from_bytes(data[end:start], "big")
            if len(data) < end:
                break
            payload = data[start:end]
        out.append((session, state, options, bytes(addressed), bytes(payload)))
        at = end
    return out


def of_session(data, session):
    return b"".join(item[4] for item in frames(data) if item[0] == session)


def dns_query(name, kind, number=0x4242):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return struct.pack(">HHHHHH", number, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", kind, 1)


# --- both ends of a connection -----------------------------------------------------------------

class Conn:
    """A TCP socket whose bytes and end are written down as they come."""

    def __init__(self, sock, reading=True):
        self.sock, self.got, self.count, self.end, self.end_at = sock, bytearray(), 0, None, None
        self.news = asyncio.Event()
        self.task = asyncio.create_task(self.read()) if reading else None

    @classmethod
    async def open(cls, port, reading=True, host="127.0.0.1"):
        sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
        sock.setblocking(False)
        if not reading:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        try:
            await asyncio.get_running_loop().sock_connect(sock, (host, port))
        except BaseException:
            sock.close()
            raise
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return cls(sock, reading)

    async def read(self):
        loop = asyncio.get_running_loop()
        try:
            while data := await loop.sock_recv(self.sock, 65536):
                self.count += len(data)
                if len(self.got) < KEPT:
                    self.got += data
                self.news.set()
            self.end = "fin"
        except OSError:
            self.end = "rst"
        self.end_at = time.monotonic()
        self.news.set()

    async def send(self, data):
        """`False`: the other side is gone."""
        try:
            await asyncio.get_running_loop().sock_sendall(self.sock, data)
            return True
        except OSError:
            return False

    async def until(self, condition, limit):
        deadline = time.monotonic() + limit
        while not condition():
            self.news.clear()
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self.news.wait(), left)
        return True

    async def has(self, count, limit=5):
        return await self.until(lambda: self.count >= count or self.end, limit) and self.count >= count

    async def ended(self, limit=LONG):
        """How the connection ended and how long that took from now."""
        start = time.monotonic()
        if not await self.until(lambda: self.end, limit):
            return {"end": "open", "end_s": None}
        return {"end": self.end, "end_s": round(max(0, self.end_at - start), 2)}

    def fin(self):
        with contextlib.suppress(OSError):
            self.sock.shutdown(socket.SHUT_WR)

    def rst(self):
        with contextlib.suppress(OSError):
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.close()

    def close(self):
        """Closes after the reading has stopped: the number of a socket closed earlier goes to a new one,
        and the end of the old reading would take the new one's bytes away."""
        if self.task and not self.task.done():
            self.task.add_done_callback(lambda _: self.sock.close())
            self.task.cancel()
        else:
            self.sock.close()


class Target:
    """A TCP listener: the case itself plays the program behind it."""

    def __init__(self, host="127.0.0.1", backlog=64, reading=True):
        self.host, self.reading = host, reading
        self.sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
        if not reading:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        self.sock.bind((host, 0))
        self.sock.listen(backlog)
        self.sock.setblocking(False)
        self.port = self.sock.getsockname()[1]
        self.at = (host, self.port)

    async def accept(self, limit=5):
        """`None`: nobody came."""
        try:
            sock, _ = await asyncio.wait_for(asyncio.get_running_loop().sock_accept(self.sock), limit)
        except asyncio.TimeoutError:
            return None
        sock.setblocking(False)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return Conn(sock, self.reading)

    def close(self):
        self.sock.close()


class Datagrams(asyncio.DatagramProtocol):
    """A UDP target: writes down whom each datagram came from and sends it back."""

    def __init__(self):
        self.seen = []

    def connection_made(self, transport):
        self.transport = transport
        self.at = transport.get_extra_info("sockname")[:2]

    def datagram_received(self, data, peer):
        self.seen.append((peer[1], len(data)))
        with contextlib.suppress(OSError):
            self.transport.sendto(data, peer)

    @classmethod
    async def start(cls):
        _, it = await asyncio.get_running_loop().create_datagram_endpoint(cls, local_addr=("127.0.0.1", 0))
        return it


class Names(asyncio.DatagramProtocol):
    """The only resolver the server is given. A: 127.0.0.1, AAAA: ::1, by the first label."""

    def __init__(self):
        self.asked = []

    def connection_made(self, transport):
        self.transport = transport

    def answer(self, query, over):
        at, labels = 12, []
        while query[at]:
            labels.append(query[at + 1:at + 1 + query[at]].decode("ascii", "replace"))
            at += 1 + query[at]
        kind = int.from_bytes(query[at + 1:at + 3], "big")
        question = query[12:at + 5]
        self.asked.append((".".join(labels), kind, over))
        first = labels[0] if labels else ""
        if first == "silent":
            return None
        data = {(1, "v4"): b"\x7f\0\0\1", (28, "v6"): bytes(15) + b"\1", (16, "v4"): b"\2ok"}.get((kind, first))
        code = 0 if first in ("v4", "v6") else 3
        out = query[:2] + struct.pack(">HHHHH", 0x8180 | code, 1, 1 if data else 0, 0, 0) + question
        if data:
            out += b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 1, len(data)) + data
        return out

    def datagram_received(self, data, peer):
        with contextlib.suppress(IndexError, OSError):
            if out := self.answer(data, "udp"):
                self.transport.sendto(out, peer)

    async def stream(self, reader, writer):
        with contextlib.suppress(asyncio.IncompleteReadError, IndexError, OSError):
            while True:
                size = int.from_bytes(await reader.readexactly(2), "big")
                if out := self.answer(await reader.readexactly(size), "tcp"):
                    writer.write(sized(out))
        writer.close()

    @classmethod
    async def start(cls):
        for _ in range(20):
            server = await asyncio.start_server(lambda r, w: it.stream(r, w), "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            try:
                _, it = await asyncio.get_running_loop().create_datagram_endpoint(cls, local_addr=("127.0.0.1", port))
            except OSError:
                server.close()
                continue
            it.port, it.server = port, server
            return it
        raise OSError("no port that is free for both TCP and UDP")


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# --- the servers -------------------------------------------------------------------------------

class Xray:
    """One process. `inbounds`: {tag: {email: (id, flow)}}."""

    def __init__(self, program, folder, name, inbounds, names, policy=None, rules=(), strict=False, sniff=False):
        self.program, self.folder, self.name = program, folder, name
        self.ports = {tag: free_port() for tag in inbounds}
        self.api_port, self.process = free_port(), None
        level = {"statsUserUplink": True, "statsUserDownlink": True, "statsUserOnline": True, **(policy or {})}
        final = {} if strict else {"finalRules": [{"action": "allow"}]}
        self.config = {
            "log": {"loglevel": "none"},
            "stats": {},
            "api": {"tag": "api", "listen": f"127.0.0.1:{self.api_port}", "services": ["HandlerService", "StatsService"]},
            "policy": {"levels": {"0": level}, "system": {"statsInboundUplink": True, "statsInboundDownlink": True,
                                                          "statsOutboundUplink": True, "statsOutboundDownlink": True}},
            "dns": {"servers": [{"address": "127.0.0.1", "port": names.port}], "queryStrategy": "UseIP",
                    "disableFallback": True, "useSystemHosts": False, "tag": "names"},
            "inbounds": [self.inbound(tag, port, inbounds[tag], sniff) for tag, port in self.ports.items()],
            "outbounds": [
                {"tag": "any", "protocol": "freedom", "settings": {"domainStrategy": "UseIP", **final}},
                {"tag": "v4", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4", **final}},
                {"tag": "plain", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}},
                {"tag": "blocked", "protocol": "blackhole"},
                {"tag": "resolver", "protocol": "dns", "settings": {"rewriteAddress": "127.0.0.1", "rewritePort": names.port}},
            ],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
                {"type": "field", "inboundTag": ["names"], "outboundTag": "plain"},
                *({"type": "field", **rule} for rule in rules)]},
        }

    @staticmethod
    def inbound(tag, port, users, sniff):
        clients = [{"id": id, "email": email, **({"flow": flow} if flow else {})} for email, (id, flow) in users.items()]
        return {"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "vless",
                "settings": {"clients": clients, "decryption": "none"},
                **({"sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}} if sniff else {})}

    async def start(self):
        path = os.path.join(self.folder, f"{self.name}.json")
        with open(path, "w", encoding="utf-8") as out:
            json.dump(self.config, out)
        quiet = subprocess.DEVNULL
        # Not awaited: an interruption must not come between the start and the note about it.
        self.process = subprocess.Popen([self.program, "run", "-c", path], stdin=quiet, stdout=quiet, stderr=quiet)
        for port in [*self.ports.values(), self.api_port]:
            for _ in range(200):
                if self.process.poll() is not None:
                    raise RuntimeError(f"the server {self.name} does not start")
                with contextlib.suppress(OSError):
                    (await Conn.open(port, reading=False)).close()
                    break
                await asyncio.sleep(0.05)
            else:
                raise RuntimeError(f"the server {self.name} does not listen")

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait(10)

    async def api(self, command, *args, data=None):
        process = await asyncio.create_subprocess_exec(
            self.program, "api", command, f"--server=127.0.0.1:{self.api_port}", "--timeout=5", *args,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        try:
            out, _ = await asyncio.wait_for(process.communicate(data), 15)
        except asyncio.TimeoutError:
            return ""
        finally:
            if process.returncode is None:
                process.kill()
        return out.decode(errors="replace") if process.returncode == 0 else ""

    async def add(self, tag, users):
        """How many the server says it took."""
        inbound = self.inbound(tag, 1, {}, False)
        inbound["settings"] = {"users": [{"id": id, "email": email} for email, id in users], "decryption": "none"}
        out = await self.api("adu", "stdin:", data=json.dumps({"inbounds": [inbound]}).encode())
        return self.confirmed(out, "Added")

    async def remove(self, tag, emails):
        return self.confirmed(await self.api("rmu", f"-tag={tag}", "--", *emails), "Removed")

    @staticmethod
    def confirmed(out, verb):
        for line in out.splitlines():
            words = line.split()
            if len(words) > 1 and words[0] == verb and words[1].isdigit():
                return int(words[1])
        return 0

    async def users(self, tag):
        out = await self.api("inbounduser", "--json", f"-tag={tag}")
        return sorted((user.get("email"), user["account"]["id"]) for user in json.loads(out or "{}").get("users", []))

    async def stats(self):
        out = await self.api("statsquery", "--json")
        return {item["name"]: int(item.get("value", 0)) for item in json.loads(out or "{}").get("stat", [])}

    async def online(self, email):
        out = await self.api("statsgetallonlineusers", "--json")
        return f"user>>>{email}>>>online" in json.loads(out or "{}").get("users", [])


class Client:
    """The official program as a client: a SOCKS port for each of `muxes`, every one with its server."""

    def __init__(self, program, folder, muxes, servers):
        self.ports = {tag: free_port() for tag in muxes}
        config = {
            "log": {"loglevel": "none"},
            "inbounds": [{"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "socks",
                          "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"}} for tag, port in self.ports.items()],
            "outbounds": [{"tag": tag, "protocol": "vless", **({"mux": mux} if mux else {}),
                           "settings": {"vnext": [{"address": "127.0.0.1", "port": servers[tag].port,
                                                   "users": [{"id": USER, "encryption": "none"}]}]}} for tag, mux in muxes.items()],
            "routing": {"rules": [{"type": "field", "inboundTag": [tag], "outboundTag": tag} for tag in muxes]},
        }
        path = os.path.join(folder, "client.json")
        with open(path, "w", encoding="utf-8") as out:
            json.dump(config, out)
        quiet = subprocess.DEVNULL
        self.process = subprocess.Popen([program, "run", "-c", path], stdin=quiet, stdout=quiet, stderr=quiet)

    async def socks(self, tag):
        """A way for datagrams: the connection that keeps it, and its port."""
        for _ in range(200):
            if self.process.poll() is not None:
                raise RuntimeError("the client does not start")
            with contextlib.suppress(OSError):
                conn = await Conn.open(self.ports[tag])
                break
            await asyncio.sleep(0.05)
        else:
            raise RuntimeError("the client does not listen")
        await conn.send(b"\5\1\0")
        await conn.has(2)
        await conn.send(b"\5\3\0\1" + bytes(6))
        if not await conn.has(12) or conn.got[3] or conn.got[5] != 1:
            conn.close()
            raise RuntimeError("the client takes no datagrams")
        return conn, int.from_bytes(conn.got[10:12], "big")

    def close(self):
        self.process.kill()
        self.process.wait(10)


class Ours(Xray):
    """Our server with the same settings, as far as it has them."""

    def __init__(self, program, folder, name, inbounds, names, policy=None, rules=(), strict=False, sniff=False):
        super().__init__(program, folder, name, inbounds, names, policy, rules, strict, sniff)
        policy = policy or {}
        self.path = os.path.join(folder, f"{name}.socket")
        self.config = {
            "control": self.path, "memory": 1 << 30,
            "request": policy.get("handshake", 4), "idle": policy.get("connIdle", 300), "idle_udp": policy.get("connIdle", 300),
            "after_client": policy.get("downlinkOnly", 5), "after_target": policy.get("uplinkOnly", 2),
            "inbounds": [{"tag": tag, "port": port, "only_ipv4": tag == "v4", "open_private": not strict and tag != "private",
                          "resolver": f"127.0.0.1:{names.port}" if tag == "private" else None,
                          "users": [{"email": email, "id": id} for email, (id, _) in inbounds[tag].items()]}
                         for tag, port in self.ports.items()]}

    async def start(self):
        path = os.path.join(self.folder, f"{self.name}.json")
        with open(path, "w", encoding="utf-8") as out:
            json.dump(self.config, out)
        quiet = subprocess.DEVNULL
        self.process = subprocess.Popen([self.program, path], stdin=quiet, stdout=quiet, stderr=quiet)
        for _ in range(200):
            if self.process.poll() is not None:
                raise RuntimeError(f"our server {self.name} does not start")
            with contextlib.suppress(OSError):
                await self.ask("status")
                return
            await asyncio.sleep(0.05)
        raise RuntimeError(f"our server {self.name} does not listen")

    async def ask(self, what, **fields):
        # A list of users is one line, longer than readers expect.
        reader, writer = await asyncio.open_unix_connection(self.path, limit=1 << 26)
        try:
            writer.write(json.dumps({"do": what, **fields}).encode() + b"\n")
            return json.loads(await asyncio.wait_for(reader.readline(), 15))
        finally:
            writer.close()

    async def add(self, tag, users):
        reply = await self.ask("add", inbound=tag, users=[{"id": id, "email": email} for email, id in users])
        return reply.get("added", 0)

    async def remove(self, tag, emails):
        return (await self.ask("remove", inbound=tag, emails=list(emails))).get("removed", 0)

    async def users(self, tag):
        return sorted((user["email"], user["id"]) for user in (await self.ask("users", inbound=tag))["users"])

    async def stats(self):
        return {item["name"]: item["value"] for item in (await self.ask("stats"))["stat"]}

    async def online(self, email):
        return f"user>>>{email}>>>online" in (await self.ask("online"))["users"]


# --- the cases ---------------------------------------------------------------------------------

CASES, EXPECTED = {}, {}


def case(server, **expected):
    """`expected`: what is known from the protocol's description. The rest is only written down."""
    def keep(run):
        CASES[run.__name__] = (server, run)
        EXPECTED[run.__name__] = expected
        return run
    return keep


class Lab:
    """What one case works with; everything opened through it is closed after it."""

    def __init__(self, server, names):
        self.server, self.names, self.mine = server, names, []

    async def client(self, first=b"", tag="in", reading=True):
        conn = await Conn.open(self.server.ports[tag], reading)
        self.mine.append(conn)
        if first:
            await conn.send(first)
        return conn

    def target(self, **options):
        target = Target(**options)
        self.mine.append(target)
        return target

    async def accept(self, target, limit=5):
        conn = await target.accept(limit)
        if conn:
            self.mine.append(conn)
        return conn

    async def datagrams(self):
        it = await Datagrams.start()
        self.mine.append(it.transport)
        return it

    async def pair(self, target=None, tag="in", user=USER, data=b"hello", reading=True):
        """A client and its target after the first bytes went both ways."""
        target = target or self.target()
        client = await self.client(request(TCP, target.at, user) + data, tag, reading)
        peer = await self.accept(target)
        if not peer:
            raise RuntimeError("the target was not reached")
        if target.reading and not await peer.has(len(data)):
            raise RuntimeError("the first bytes did not arrive")
        return client, peer

    def close(self):
        for item in self.mine:
            with contextlib.suppress(OSError):
                item.close()


async def echoes(client, peer, data=b"ping"):
    """Whether bytes still pass both ways."""
    before = peer.count
    await client.send(data)
    if not await peer.has(before + len(data), 2):
        return False
    before = client.count
    await peer.send(data)
    return await client.has(before + len(data), 2)


async def mux_echoes(client, session, datagrams=None, data=b"ping", peer=None):
    """The same for a session; `peer` is its TCP target, without one the target echoes itself."""
    before = len(of_session(client.got, session))
    if peer:
        count = peer.count
        await client.send(frame(session, ONGOING, data=data))
        if not await peer.has(count + len(data), 2):
            return False
        await peer.send(data)
    else:
        await client.send(frame(session, ONGOING, datagrams.at, UDP, data))
    return await client.until(lambda: len(of_session(client.got, session)) >= before + len(data), 2)


# 1. TCP

async def exchange(lab, target, name=None, pieces=None):
    head = request(TCP, name or target.at)
    client = await lab.client()
    if pieces == "bytes":
        for byte in head + b"hello":
            await client.send(bytes([byte]))
            await asyncio.sleep(0.002)
    elif pieces == "later":
        await client.send(head)
        await asyncio.sleep(0.5)
        await client.send(b"hello")
    else:
        await client.send(head + b"hello")
    peer = await lab.accept(target)
    if not peer:
        return {"reached": False, **await client.ended(5)}
    await peer.has(5)
    await peer.send(b"world")
    await client.has(7)
    peer.fin()
    end = await client.ended()
    return {"reached": True, "up": bytes(peer.got).hex(), "down": bytes(client.got).hex(), **end}


ECHOED = {"reached": True, "up": b"hello".hex(), "down": "0000" + b"world".hex()}


@case("usual", **ECHOED)
async def tcp_ipv4(lab):
    return await exchange(lab, lab.target())


@case("usual", **ECHOED)
async def tcp_ipv6(lab):
    return await exchange(lab, lab.target(host="::1"))


@case("usual", **ECHOED)
async def tcp_name(lab):
    target = lab.target()
    return await exchange(lab, target, ("v4.example", target.port))


@case("usual", **ECHOED)
async def tcp_address_as_name(lab):
    target = lab.target()
    head = request(TCP) + struct.pack(">H", target.port) + b"\x02\x09127.0.0.1"
    client = await lab.client(head + b"hello")
    peer = await lab.accept(target)
    if not peer:
        return {"reached": False, **await client.ended(5)}
    await peer.has(5)
    await peer.send(b"world")
    await client.has(7)
    return {"reached": True, "up": bytes(peer.got).hex(), "down": bytes(client.got).hex()}


@case("usual", **ECHOED)
async def tcp_byte_by_byte(lab):
    return await exchange(lab, lab.target(), pieces="bytes")


@case("usual", **ECHOED)
async def tcp_data_later(lab):
    return await exchange(lab, lab.target(), pieces="later")


@case("usual", **ECHOED)
async def tcp_route_bytes(lab):
    client, peer = await lab.pair(user=ROUTED)
    await peer.send(b"world")
    await client.has(7)
    return {"reached": True, "up": bytes(peer.got).hex(), "down": bytes(client.got).hex()}


@case("usual")
async def answer_without_data(lab):
    """Does the answer's header come before the target says anything? Is it there at its end?"""
    client, peer = await lab.pair()
    await asyncio.sleep(1.5)
    silent = bytes(client.got).hex()
    peer.fin()
    end = await client.ended()
    return {"while_silent": silent, "after_end": bytes(client.got).hex(), **end}


@case("usual")
async def header_without_data(lab):
    """Is the target connected before the client sends anything for it?"""
    target = lab.target()
    client = await lab.client(request(TCP, target.at))
    start = time.monotonic()
    peer = await lab.accept(target, 4)
    return {"connected": bool(peer), "connected_s": round(time.monotonic() - start, 2), "answer": bytes(client.got).hex()}


# 2, 3. UDP and Mux

@case("usual")
async def udp_command(lab):
    echo = await lab.datagrams()
    client = await lab.client(request(UDP, echo.at) + sized(b"one") + sized(b"three"))
    await client.has(2 + 5 + 7)
    out = {"down": bytes(client.got).hex(), "ports": len({port for port, _ in echo.seen})}
    await client.send(sized(b""))
    await client.send(sized(b"x" * 1472))
    await client.has(2 + 5 + 7 + 1474)
    out |= {"sizes": [size for _, size in echo.seen], "alive": client.end is None}
    client.fin()
    return out | await client.ended()


@case("usual")
async def udp_command_large(lab):
    out = {}
    for size in (8191, 8192, 8193, 9000):
        echo = await lab.datagrams()
        client = await lab.client(request(UDP, echo.at) + sized(b"y" * size))
        came = await client.has(2 + 2 + size, 1.5)
        out[str(size)] = {"seen": [seen for _, seen in echo.seen], "back": came, "end": client.end}
    return out


@case("usual", first=True, second=True)
async def mux_two_tcp_sessions(lab):
    one, two = lab.target(), lab.target()
    client = await lab.client(request(MUX) + frame(1, OPENING, one.at, data=b"a") + frame(2, OPENING, two.at, data=b"b"))
    first, second = await lab.accept(one), await lab.accept(two)
    if not (first and second):
        return {"first": bool(first), "second": bool(second)}
    out = {"first": await mux_echoes(client, 1, peer=first), "second": await mux_echoes(client, 2, peer=second)}
    first.fin()
    await asyncio.sleep(0.5)
    out["frames_at_end"] = [item[:3] for item in frames(client.got) if item[1] == ENDING]
    out["second_after_end"] = await mux_echoes(client, 2, peer=second)
    await client.send(frame(2, ENDING))
    out |= {f"target_{key}": value for key, value in (await second.ended()).items()}
    out |= await client.ended(3)
    return out


@case("usual")
async def mux_open_without_data(lab):
    """A session opened by a frame without data: is the target connected?"""
    target = lab.target()
    await lab.client(request(MUX) + frame(1, OPENING, target.at))
    return {"connected": bool(await lab.accept(target, 3))}


@case("usual")
async def mux_refused_target_and_neighbour(lab):
    good = lab.target()
    client = await lab.client(request(MUX) + frame(1, OPENING, good.at, data=b"a"))
    peer = await lab.accept(good)
    await client.send(frame(2, OPENING, ("127.0.0.1", free_port()), data=b"b"))
    await client.send(frame(3, OPENING, ("none.example", 80), data=b"c"))
    await asyncio.sleep(2)
    return {"ends": sorted(item[:3] for item in frames(client.got) if item[1] == ENDING),
            "neighbour": bool(peer) and await mux_echoes(client, 1, peer=peer)}


@case("usual")
async def mux_client_ends_abruptly(lab):
    target = lab.target()
    client = await lab.client(request(MUX) + frame(1, OPENING, target.at, data=b"a"))
    peer = await lab.accept(target)
    client.rst()
    return await peer.ended()


@case("usual")
async def mux_unknown_session(lab):
    """Data for a session nobody opened, then for one that is."""
    target = lab.target()
    client = await lab.client(request(MUX) + frame(1, OPENING, target.at, data=b"a"))
    peer = await lab.accept(target)
    await client.send(frame(9, ONGOING, data=b"lost"))
    await asyncio.sleep(0.5)
    return {"frames": [item[:3] for item in frames(client.got)], "neighbour": await mux_echoes(client, 1, peer=peer)}


@case("usual")
async def mux_keep_alive(lab):
    """An idle frame, bare and with data."""
    target = lab.target()
    client = await lab.client(request(MUX) + frame(0, IDLING) + frame(0, IDLING, data=b"zzz") + frame(1, OPENING, target.at, data=b"a"))
    peer = await lab.accept(target)
    return {"alive": bool(peer) and await mux_echoes(client, 1, peer=peer)}


@case("usual")
async def mux_bad_frames(lab):
    """After each the session opened before it is tried, then the end of the connection."""
    bad = {
        "short": sized(b"\0\1\2"),
        "long": sized(struct.pack(">HBB", 9, ONGOING, 0) + bytes(509)),
        "full": sized(struct.pack(">HBB", 9, ONGOING, 0) + bytes(508)),
        "state": frame(1, 7),
        "network": frame(9, OPENING, ("127.0.0.1", 9), network=9),
        "same": None,
    }

    async def one(data):
        target = lab.target()
        client = await lab.client(request(MUX) + frame(1, OPENING, target.at, data=b"a"))
        peer = await lab.accept(target)
        # The last one opens the same session again.
        await client.send(data if data is not None else frame(1, OPENING, target.at, data=b"again"))
        await asyncio.sleep(0.5)
        # `alive` is about the first target, also when the number belongs to a new session.
        seen = {"alive": await mux_echoes(client, 1, peer=peer), **await client.ended(2)}
        if data is None:
            other = await lab.accept(target, 1)
            seen |= {"first_got": bytes(peer.got).decode(), "first_end": peer.end,
                     "other_got": bytes(other.got).decode() if other and await other.has(1, 1) else None}
        return seen

    return dict(zip(bad, await asyncio.gather(*map(one, bad.values()))))


@case("usual", echoed=True, one_port=True)
async def xudp_many_peers(lab):
    one, two = await lab.datagrams(), await lab.datagrams()
    first = frame(0, OPENING, one.at, UDP, b"one", resume=b"resume-1")
    client = await lab.client(request(MUX) + first)
    await client.until(lambda: of_session(client.got, 0), 5)
    ok = await mux_echoes(client, 0, two, b"two") and await mux_echoes(client, 0, one, b"one")
    ports = {port for port, _ in one.seen + two.seen}
    answers = [(item[1], item[2], len(item[3]), item[4].decode()) for item in frames(client.got)]
    return {"echoed": ok, "one_port": len(ports) == 1, "answers": answers}


@case("usual")
async def xudp_sizes(lab):
    async def one(size):
        echo = await lab.datagrams()
        client = await lab.client(request(MUX) + frame(0, OPENING, echo.at, UDP, b"one", resume=b"size%04d" % size))
        await client.until(lambda: of_session(client.got, 0), 5)
        await client.send(frame(0, ONGOING, echo.at, UDP, b"z" * size))
        await asyncio.sleep(1)
        return {"seen": [seen for _, seen in echo.seen][1:], "alive": await mux_echoes(client, 0, echo), "end": client.end}

    sizes = (0, 1, 8191, 8192, 8193, 9000)
    return dict(zip(map(str, sizes), await asyncio.gather(*map(one, sizes))))


@case("usual", same_port=True, other_port=True)
async def xudp_resume(lab):
    echo = await lab.datagrams()

    async def join(resume):
        client = await lab.client(request(MUX) + frame(0, OPENING, echo.at, UDP, b"one", resume=resume))
        await client.until(lambda: of_session(client.got, 0), 5)
        return client, echo.seen[-1][0]

    before, first = await join(b"socket-1")
    _, second = await join(b"socket-1")
    old = await before.ended(3)
    third, port = await join(b"socket-2")
    third.rst()
    await asyncio.sleep(1)
    _, back = await join(b"socket-2")
    return {"same_port": first == second, "other_port": port != first, "port_after_break": back == port,
            "old_frames": [item[:3] for item in frames(before.got)], **old}


@case("usual")
async def xudp_without_resume(lab):
    """No resume bytes at all, and zeros."""
    out = {}
    for name, resume in (("none", b""), ("zeros", bytes(8))):
        echo = await lab.datagrams()
        ports = []
        for _ in range(2):
            client = await lab.client(request(MUX) + frame(0, OPENING, echo.at, UDP, b"one", resume=resume))
            await client.until(lambda: of_session(client.got, 0), 2)
            ports.append(echo.seen[-1][0] if echo.seen else None)
        out[name] = {"echoed": None not in ports, "same_port": ports[0] == ports[1]}
    return out


def asked(conn):
    """What a client asked for: the command, and resume of every UDP session opened with Mux."""
    data = bytes(conn.got)
    if len(data) < 19 or len(data) < 19 + data[17]:
        return None, []
    at = 18 + data[17]
    if data[at] != MUX:
        return data[at], []
    # The target here is IPv4 always: network, port and address take 8 bytes.
    return MUX, [item[3][8:] for item in frames(b"\0\0" + data[at + 1:]) if item[1] == OPENING and item[3][:1] == bytes([UDP])]


@case("usual")
async def official_client_resume(lab):
    """What the official client sends for a UDP socket, and whether it repeats that after a break."""
    if isinstance(lab.server, Ours):
        return {"skipped": True}
    muxes = {"plain": None, "mux": {"enabled": True, "concurrency": 8},
             "xudp": {"enabled": True, "concurrency": -1, "xudpConcurrency": 8}}
    targets = {tag: lab.target() for tag in muxes}
    program = Client(lab.server.program, lab.server.folder, muxes, targets)
    lab.mine.append(program)
    # Nobody is there, and nobody is asked: everything ends at the case itself.
    datagram = b"\0\0\0\1" + socket.inet_aton("192.0.2.7") + struct.pack(">H", 9000) + b"hello"

    async def one(tag):
        came = []

        async def come():
            while True:
                if conn := await lab.accept(targets[tag], 60):
                    came.append(conn)
                    await conn.send(b"\0\0")

        async def speak(transport, port, since, count=1):
            """Until so many sessions more were opened. Whoever speaks once may do it into a dead connection."""
            for _ in range(20):
                transport.sendto(datagram, ("127.0.0.1", port))
                await asyncio.sleep(0.2)
                found = [asked(conn) for conn in came[since:]]
                if any(command == UDP for command, _ in found) or sum(len(ids) for _, ids in found) >= count:
                    break
            return [asked(conn) for conn in came[since:]]

        async def source():
            conn, port = await program.socks(tag)
            lab.mine.append(conn)
            transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0))
            lab.mine.append(transport)
            return transport, port

        coming = asyncio.create_task(come())
        try:
            first, second = await source(), await source()
            before = await speak(*first, 0)
            both = await speak(*second, 0, 2)
            since = len(came)
            for conn in came:
                conn.rst()
            after = await speak(*first, since)
        finally:
            coming.cancel()
        ids, all_ids, again = ([id for _, ids in found for id in ids] for found in (before, both, after))
        return {"commands": sorted({command for command, _ in both if command}), "connections": since,
                "length": len(ids[0]) if ids else None, "zeros": not any(ids[0]) if ids else None,
                "other_differs": len(set(all_ids)) > 1, "came_back": bool(after),
                "repeats": bool(ids) and ids[0] in again}

    return dict(zip(muxes, await asyncio.gather(*map(one, muxes))))


# 4, 6, 7. Requests that are wrong, cut or slow

BAD = {
    "stranger": lambda at: request(TCP, at, user=STRANGER),
    "version": lambda at: request(TCP, at, version=1),
    "command_0": lambda at: request(0, at),
    "command_4": lambda at: request(4, at),
    "address_0": lambda at: request(TCP) + struct.pack(">HB", at[1], 0) + b"\x7f\0\0\1",
    "address_4": lambda at: request(TCP) + struct.pack(">HB", at[1], 4) + b"\x7f\0\0\1",
    "empty_name": lambda at: request(TCP) + struct.pack(">HBB", at[1], 2, 0),
    "bad_name": lambda at: request(TCP) + struct.pack(">HBB", at[1], 2, 3) + b"\xff\0/",
    "space_in_name": lambda at: request(TCP, ("v4 .example", at[1])),
    "zero_in_name": lambda at: request(TCP, ("v4\0.example", at[1])),
    "line_in_name": lambda at: request(TCP, ("v4.example\n", at[1])),
    "port_0": lambda at: request(TCP, (at[0], 0)),
    "vision_not_allowed": lambda at: request(TCP, at, extras=VISION),
    "unknown_flow": lambda at: request(TCP, at, extras=b"\x0a\x01x"),
    "extras_garbage": lambda at: request(TCP, at, extras=b"\xff\xff\xff"),
    "extras_unknown_field": lambda at: request(TCP, at, extras=b"\x12\x01x"),
}


async def refused(lab, head, tail=b"hello", tag="in"):
    target = lab.target()
    client = await lab.client(head(target.at) + tail, tag)
    peer, end = await asyncio.gather(lab.accept(target, 3), client.ended())
    return {"reached": bool(peer), "answer": bytes(client.got).hex(), **end}


@case("usual")
async def bad_requests(lab):
    """The whole request and a little data at once."""
    return dict(zip(BAD, await asyncio.gather(*(refused(lab, head) for head in BAD.values()))))


@case("usual")
async def bad_requests_and_much_data(lab):
    """Unread bytes turn a close into a reset, and the client sees the difference."""
    names = ("stranger", "version", "command_4")
    return dict(zip(names, await asyncio.gather(*(refused(lab, BAD[name], bytes(60_000)) for name in names))))


@case("usual")
async def bad_requests_read_so_far(lab):
    """Nothing behind the wrong byte: is it refused at once, or is more awaited?"""
    heads = {"version_byte": b"\1", "stranger": b"\0" + uuid(STRANGER), "stranger_and_extras": b"\0" + uuid(STRANGER) + b"\0",
             "stranger_no_address": b"\0" + uuid(STRANGER) + b"\0\1", "command": request(4)}
    return dict(zip(heads, await asyncio.gather(*(refused(lab, lambda _, head=head: head, b"") for head in heads.values()))))


@case("usual")
async def unfinished_requests(lab):
    """The header stops at each place; then an end, or silence for as long as the server bears it."""
    whole = request(TCP, ("127.0.0.1", 9))
    out = {}

    async def one(count, how):
        client = await lab.client(whole[:count])
        if how == "fin":
            await asyncio.sleep(0.2)
            client.fin()
        end = await client.ended()
        out[f"{count}_{how}"] = {"answer": bytes(client.got).hex(), **end}

    await asyncio.gather(*(one(count, how) for count in (0, 1, 16, 17, 18, 19, 21, 25) for how in ("fin", "silence")))
    return dict(sorted(out.items()))


@case("short")
async def slow_request(lab):
    """A byte now and then: does the limit count from the start or from the last byte?"""
    target = lab.target()
    client = await lab.client()
    start = time.monotonic()
    for byte in request(TCP, target.at):
        if client.end or not await client.send(bytes([byte])):
            break
        await asyncio.sleep(0.4)
    end = await client.ended(5)
    return {"reached": bool(await lab.accept(target, 0.2)), "end": end["end"],
            "since_start_s": round((client.end_at or time.monotonic()) - start, 2)}


@case("vision")
async def flows_that_differ(lab):
    """The user has the flow, the request does not, and the other way round without TLS below."""
    plain, vision, mux = await asyncio.gather(
        refused(lab, lambda at: request(TCP, at)), refused(lab, lambda at: request(TCP, at, extras=VISION)),
        refused(lab, lambda _: request(MUX)))
    return {"without": plain, "with": vision, "mux_without": mux}


# 9. Ends

@case("usual")
async def client_ends_first(lab):
    """The client is done, the target goes on sending: for how long?"""
    client, peer = await lab.pair()
    client.fin()
    seen = await peer.ended()
    start, alive = time.monotonic(), 0
    while time.monotonic() - start < LONG and not client.end:
        if not await peer.send(b"more"):
            break
        alive = time.monotonic() - start
        await asyncio.sleep(0.25)
    return {"target_end": seen["end"], "target_end_s": seen["end_s"], "passed_s": round(alive, 1), "client": client.end or "open"}


@case("usual")
async def client_ends_and_target_is_silent(lab):
    client, peer = await lab.pair()
    client.fin()
    client_end, peer_end = await asyncio.gather(client.ended(), peer.ended())
    return {"client": client_end, "target": peer_end}


@case("usual")
async def target_ends_first(lab):
    client, peer = await lab.pair()
    await peer.send(b"bye")
    peer.fin()
    seen = await client.ended()
    start, alive = time.monotonic(), 0
    while time.monotonic() - start < LONG and not peer.end:
        if not await client.send(b"more"):
            break
        alive = time.monotonic() - start
        await asyncio.sleep(0.25)
    return {"client_end": seen["end"], "client_end_s": seen["end_s"], "answer": bytes(client.got).hex(),
            "passed_s": round(alive, 1), "target": peer.end or "open"}


@case("usual")
async def target_ends_and_client_is_silent(lab):
    client, peer = await lab.pair()
    peer.fin()
    client_end, peer_end = await asyncio.gather(client.ended(), peer.ended())
    return {"client": client_end, "target": peer_end}


@case("usual")
async def resets(lab):
    client, peer = await lab.pair()
    client.rst()
    target_sees = await peer.ended()
    client, peer = await lab.pair()
    await peer.send(b"part")
    await client.has(6)
    peer.rst()
    return {"target_sees": target_sees, "client_sees": await client.ended()}


@case("usual", whole=True)
async def nothing_is_lost_at_the_end(lab):
    """The target sends much and closes at once."""
    client, peer = await lab.pair()
    size = 4 * 1024 * 1024
    await peer.send(bytes(size))
    peer.fin()
    end = await client.ended()
    return {"whole": client.count == size + 2, **end}


# 10, 11. Targets that fail, and silence

@case("usual")
async def failed_targets(lab):
    async def one(at):
        client = await lab.client(request(TCP, at) + b"hello")
        return {**await client.ended(), "answer": bytes(client.got).hex()}

    full = lab.target(backlog=0)
    # Fill the queue, so that the next connection gets no answer at all.
    for _ in range(4):
        sock = socket.socket()
        sock.setblocking(False)
        lab.mine.append(sock)
        with contextlib.suppress(OSError):
            sock.connect(full.at)
    await asyncio.sleep(0.2)
    targets = {"refused": ("127.0.0.1", free_port()), "no_name": ("none.example", 80), "silent_name": ("silent.example", 80),
               "no_answer": full.at}
    return dict(zip(targets, await asyncio.gather(*map(one, targets.values()))))


@case("short")
async def idle(lab):
    """The limit is 3 s here. What counts as life: bytes one way are enough?"""
    client, peer = await lab.pair()
    silent = asyncio.gather(client.ended(), peer.ended())
    one_way, its_peer = await lab.pair()

    async def drip():
        for _ in range(14):
            if not await its_peer.send(b"."):
                break
            await asyncio.sleep(0.5)
        return one_way.end or "open"

    echo = await lab.datagrams()
    udp = await lab.client(request(MUX) + frame(0, OPENING, echo.at, UDP, b"one", resume=b"idle-udp"))
    command = await lab.client(request(UDP, echo.at) + sized(b"one"))
    ends = await asyncio.gather(silent, drip(), udp.ended(), command.ended())
    return {"client": ends[0][0], "target": ends[0][1], "one_way": ends[1], "xudp": ends[2], "udp": ends[3],
            "xudp_frames": [item[:3] for item in frames(udp.got)]}


# 12, 13, 17. The list changes

@case("usual")
async def user_removed(lab):
    email, id = "leaving", numbered(1)
    out = {"added": await lab.server.add("changing", [(email, id)])}
    client, peer = await lab.pair(tag="changing", user=id)
    target, echo = lab.target(), await lab.datagrams()
    mux = await lab.client(request(MUX, user=id) + frame(1, OPENING, target.at, data=b"a"), "changing")
    session = await lab.accept(target)
    udp = await lab.client(request(MUX, user=id) + frame(0, OPENING, echo.at, UDP, b"one", resume=b"leaving1"), "changing")
    await udp.until(lambda: of_session(udp.got, 0), 5)
    out["removed"] = await lab.server.remove("changing", [email])
    await asyncio.sleep(1)
    out |= {"tcp_goes_on": await echoes(client, peer), "mux_goes_on": await mux_echoes(mux, 1, peer=session),
            "xudp_goes_on": await mux_echoes(udp, 0, echo)}
    other = lab.target()
    await mux.send(frame(2, OPENING, other.at, data=b"b"))
    out["mux_new_session"] = bool(await lab.accept(other, 1))
    out["new"] = await refused(lab, lambda at: request(TCP, at, user=id), tag="changing")
    out["removed_again"] = await lab.server.remove("changing", [email])
    return out


@case("usual")
async def user_added_twice(lab):
    async def enters(id):
        with contextlib.suppress(RuntimeError):
            await lab.pair(tag="twice", user=id)
            return True
        return False

    async def try_add(*users):
        return await lab.server.add("twice", users)

    one, two, three = numbered(11), numbered(12), numbered(13)
    out = {"first": await try_add(("twice", one)), "same": await try_add(("twice", one)), "other_id": await try_add(("twice", two))}
    out |= {"one_enters": await enters(one), "two_enters": await enters(two)}
    out["other_email"] = await try_add(("again", one))
    routed = three[:14] + "2222" + three[18:]
    out |= {"route_bytes": [await try_add(("third", three)), await try_add(("fourth", routed))]}
    out["good_and_bad"] = await try_add(("fifth", numbered(15)), ("twice", numbered(16)), ("sixth", numbered(17)))
    out["listed"] = [email for email, _ in await lab.server.users("twice")]
    out["removed"] = await lab.server.remove("twice", ["again"])
    out["one_enters_after"] = await enters(one)
    out["good_with_absent"] = await lab.server.remove("twice", ["third", "nobody", "fifth"])
    out["listed_after"] = [email for email, _ in await lab.server.users("twice")]
    return out


@case("usual", added=[1000] * 4, removed=[1000] * 2, others_failed=0, others_broken=0, rounds_wrong=0)
async def list_changes_under_load(lab):
    open_ones = [await lab.pair(tag="crowd") for _ in range(20)]
    done, failed, tried = asyncio.Event(), 0, 0

    async def newcomers():
        nonlocal failed, tried
        while not done.is_set():
            tried += 1
            try:
                client, peer = await lab.pair(tag="crowd")
                client.close()
                peer.close()
            except (RuntimeError, OSError):
                failed += 1
            await asyncio.sleep(0.02)

    coming = asyncio.create_task(newcomers())
    batches = [[(f"crowd-{number}", numbered(number)) for number in range(start, start + 1000)] for start in range(1000, 5000, 1000)]
    added = [await lab.server.add("crowd", batch) for batch in batches]
    removed = [await lab.server.remove("crowd", [email for email, _ in batch]) for batch in batches[:2]]
    # A fast server is done before anybody comes: the last batch goes and returns as long as needed.
    wrong, emails = 0, [email for email, _ in batches[-1]]
    while tried < ENOUGH:
        wrong += await lab.server.remove("crowd", emails) != 1000
        wrong += await lab.server.add("crowd", batches[-1]) != 1000
    done.set()
    await coming
    alive = await asyncio.gather(*(echoes(*pair) for pair in open_ones))
    return {"added": added, "removed": removed, "others_failed": failed, "others_broken": alive.count(False), "rounds_wrong": wrong}


# 14. Counters

@case("usual")
async def counters(lab):
    """What is counted besides the client's own bytes, and who is online when."""
    out = {}

    async def read(email):
        stats = await lab.server.stats()
        return [stats.get(f"user>>>{email}>>>traffic>>>{way}", -1) for way in ("uplink", "downlink")]

    email, id = "metered", numbered(21)
    out["online_before"] = await lab.server.online(email)
    client, peer = await lab.pair(tag="metered", user=id, data=bytes(1000))
    out["online_open"] = await lab.server.online(email)
    await peer.send(bytes(2000))
    await client.has(2002)
    out["open"] = await read(email)
    client.close()
    await peer.ended(3)
    start, online = time.monotonic(), True
    while online and time.monotonic() - start < 8:
        online = await lab.server.online(email)
        await asyncio.sleep(0.25)
    out["online_after"], out["offline_s"] = online, round(time.monotonic() - start, 1)
    out["closed"] = await read(email)
    stats = await lab.server.stats()
    out["inbound"] = [stats.get(f"inbound>>>metered>>>traffic>>>{way}", -1) for way in ("uplink", "downlink")]
    # By UDP in Mux: 100 bytes up and down.
    email, id = "metered-udp", numbered(22)
    echo = await lab.datagrams()
    udp = await lab.client(request(MUX, user=id) + frame(0, OPENING, echo.at, UDP, bytes(100), resume=b"metered1"), "metered")
    await udp.until(lambda: of_session(udp.got, 0), 5)
    await asyncio.sleep(0.5)
    out["xudp"], out["xudp_wire"] = await read(email), udp.count
    await lab.server.remove("metered", [email])
    out["removed"], out["online_removed"] = await read(email), await lab.server.online(email)
    return out


# 15. Where one may go

async def reaches(lab, at, target, tag, data=b"hello"):
    client = await lab.client(request(TCP, at) + data, tag)
    peer, end = await asyncio.gather(lab.accept(target, 2), client.ended(3))
    return {"reached": bool(peer), "answer": bytes(client.got).hex(), **end}


@case("rules")
async def closed_addresses(lab):
    """127.0.0.1 is closed by a rule: written as an address, inside IPv6, as text, behind a name."""
    async def one(host):
        target = lab.target()
        return await reaches(lab, (host, target.port), target, "private")

    hosts = {"address": "127.0.0.1", "mapped": "::ffff:127.0.0.1", "zero": "0.0.0.0", "name": "v4.example", "localhost": "localhost",
             "root": "localhost.", "short": "127.1", "number": "2130706433"}
    out = dict(zip(hosts, await asyncio.gather(*map(one, hosts.values()))))
    echo = await lab.datagrams()
    udp = await lab.client(request(MUX) + frame(0, OPENING, echo.at, UDP, b"one", resume=b"private1"), "private")
    out["xudp"] = {**await udp.ended(2), "seen": len(echo.seen), "frames": [item[:3] for item in frames(udp.got)]}
    return out


@case("rules")
async def only_ipv4(lab):
    async def one(host):
        target = lab.target(host="::1")
        return await reaches(lab, (host, target.port), target, "v4")

    hosts = {"address": "::1", "name": "v6.example"}
    return dict(zip(hosts, await asyncio.gather(*map(one, hosts.values()))))


@case("strict")
async def closed_without_rules(lab):
    """What the server closes by itself."""
    async def one(host):
        target = lab.target()
        return await reaches(lab, (host, target.port), target, "in")

    hosts = {"address": "127.0.0.1", "name": "v4.example"}
    return dict(zip(hosts, await asyncio.gather(*map(one, hosts.values()))))


@case("rules")
async def port_53(lab):
    """Whatever address a client asks at port 53, the given resolver answers."""
    at, out = ("127.0.0.1", 53), {}
    for kind, name in ((1, "a"), (28, "aaaa"), (16, "txt"), (65, "https")):
        query = dns_query(f"v4.{name}.example", kind)
        udp = await lab.client(request(MUX) + frame(0, OPENING, at, UDP, query, resume=b"resolve%d" % (kind % 10)), "private")
        await udp.until(lambda: of_session(udp.got, 0), 2)
        tcp = await lab.client(request(TCP, at) + sized(query), "private")
        await tcp.has(12, 2)
        asked = [over for asked, asked_kind, over in lab.names.asked if asked == f"v4.{name}.example" and asked_kind == kind]
        out[name] = {"udp": of_session(udp.got, 0).hex(), "tcp": bytes(tcp.got).hex(), "asked": asked, "tcp_end": tcp.end}
    return out


@case("rules")
async def bittorrent(lab):
    """A rule closes the protocol; what is it recognised by, and what do both sides see?"""
    async def tcp(data):
        target = lab.target()
        client = await lab.client(request(TCP, target.at) + data, "torrent")
        peer, end = await asyncio.gather(lab.accept(target, 2), client.ended(3))
        return {"reached": bool(peer), "passed": peer.count if peer else 0, "answer": bytes(client.got).hex(), **end}

    async def udp(data, number):
        echo = await lab.datagrams()
        client = await lab.client(request(MUX) + frame(0, OPENING, echo.at, UDP, data, resume=b"torrent%d" % number), "torrent")
        await asyncio.sleep(1.5)
        return {"seen": len(echo.seen), "frames": [item[:3] for item in frames(client.got)], "end": client.end}

    hello = b"\x13BitTorrent protocol" + bytes(8) + b"h" * 20 + b"p" * 20
    first = [tcp(hello), tcp(b"\x13BitTorrent protoco"), tcp(b"GET / HTTP/1.1\r\nHost: v4.example\r\n\r\n"), tcp(b"plain bytes")]
    second = [udp(b"d1:ad2:id20:" + b"i" * 20 + b"e1:q4:ping1:t2:aa1:y1:qe", 1),
              udp(bytes.fromhex("4100") + bytes(18), 2), udp(b"plain bytes", 3)]
    names = ("hello", "cut_hello", "http", "plain", "dht", "utp", "plain_udp")
    return dict(zip(names, await asyncio.gather(*first, *second)))


@case("rules")
async def first_bytes_are_awaited(lab):
    """Recognising protocols: is a client that waits for the target's greeting kept waiting?"""
    target = lab.target()
    client = await lab.client(request(TCP, target.at), "torrent")
    start = time.monotonic()
    peer = await lab.accept(target, 5)
    connected = round(time.monotonic() - start, 2)
    if peer:
        await peer.send(b"greeting")
        await client.has(10)
    return {"connected": bool(peer), "connected_s": connected, "answer": bytes(client.got).hex()}


# 16, 18. Readers that do not read

async def pump(conn):
    """How much the other side took before it stopped."""
    loop, sent, block = asyncio.get_running_loop(), 0, bytes(65536)
    while sent < PUMP:
        try:
            await asyncio.wait_for(loop.sock_sendall(conn.sock, block), 1.5)
        except (asyncio.TimeoutError, OSError):
            break
        sent += len(block)
    return sent


@case("usual", down_stops=True, up_stops=True, neighbour=True)
async def nobody_reads(lab):
    client, peer = await lab.pair(reading=False)
    down = await pump(peer)
    other, its_peer = await lab.pair(lab.target(reading=False))
    up = await pump(other)
    neighbour = await echoes(*await lab.pair())
    return {"down_stops": down < PUMP, "up_stops": up < PUMP, "neighbour": neighbour,
            "still_open": bool(client and its_peer and other.end is None)}


@case("usual")
async def mux_one_session_is_not_read(lab):
    stuck, good = lab.target(reading=False), lab.target()
    client = await lab.client(request(MUX) + frame(1, OPENING, stuck.at, data=b"a") + frame(2, OPENING, good.at, data=b"b"))
    await lab.accept(stuck)
    peer = await lab.accept(good)
    block, sent = b"".join(frame(1, ONGOING, data=bytes(8192)) for _ in range(8)), 0
    loop = asyncio.get_running_loop()
    while sent < PUMP:
        try:
            await asyncio.wait_for(loop.sock_sendall(client.sock, block), 1.5)
        except (asyncio.TimeoutError, OSError):
            # A frame may be cut here, so the neighbour is tried only from the target's side.
            break
        sent += 65536
    before = len(of_session(client.got, 2))
    await peer.send(b"ping")
    down = await client.until(lambda: len(of_session(client.got, 2)) >= before + 4, 2)
    up = await mux_echoes(client, 2, peer=peer) if sent >= PUMP else False
    return {"stops": sent < PUMP, "neighbour_down": down, "neighbour_up": up, "end": client.end}


# --- running -----------------------------------------------------------------------------------

def servers(kind, program, folder, names):
    one = {"user": (USER, None)}
    private = ["127.0.0.0/8", "0.0.0.0/8"]
    rules = [{"inboundTag": ["private"], "port": 53, "network": "tcp,udp", "outboundTag": "resolver"},
             {"inboundTag": ["private"], "ip": private, "outboundTag": "blocked"},
             {"inboundTag": ["torrent"], "protocol": ["bittorrent"], "outboundTag": "blocked"},
             {"inboundTag": ["v4"], "network": "tcp,udp", "outboundTag": "v4"}]
    changing = {"in": one, "changing": one, "twice": one, "crowd": one,
                "metered": {"metered": (numbered(21), None), "metered-udp": (numbered(22), None)}}
    short = {"handshake": 2, "connIdle": 3, "uplinkOnly": 1, "downlinkOnly": 1}

    def make(name, inbounds, **options):
        return kind(program, folder, name, inbounds, names, **options)

    return {
        "usual": make("usual", changing),
        "short": make("short", {"in": one}, policy=short),
        "vision": make("vision", {"in": {"user": (USER, "xtls-rprx-vision")}}),
        "strict": make("strict", {"in": one}, strict=True),
        "rules": make("rules", {"private": one, "torrent": one, "v4": one}, rules=rules, sniff=True),
    }


async def run_case(name, running, names, limit):
    server, run = CASES[name]
    if isinstance(running[server], Exception):
        return {"lab": str(running[server])}
    lab, start = Lab(running[server], names), time.monotonic()
    try:
        # JSON has no tuples: what is compared is what is written.
        seen = json.loads(json.dumps(await asyncio.wait_for(run(lab), limit)))
    except asyncio.TimeoutError:
        seen = {"lab": "took too long"}
    except Exception as error:  # one broken case must not cost the others
        seen = {"lab": f"{type(error).__name__} at line {last_line(error)}: {error}"}
    finally:
        lab.close()
    return seen | {"took_s": round(time.monotonic() - start, 1)}


def last_line(error):
    trace, line = error.__traceback__, 0
    while trace:
        if trace.tb_frame.f_code.co_filename == __file__:
            line = trace.tb_lineno
        trace = trace.tb_next
    return line


async def run_all(kind, program, chosen, limit, seen, save):
    """Puts what was seen into `seen`, and saves it after every case: an interruption costs only the rest."""
    async def one(name, running):
        seen[name] = await run_case(name, running, names, limit)
        save()

    names = await Names.start()
    with tempfile.TemporaryDirectory() as folder:
        started = servers(kind, program, folder, names)
        try:
            results = await asyncio.gather(*(server.start() for server in started.values()), return_exceptions=True)
            running = {name: result or server for (name, server), result in zip(started.items(), results)}
            await asyncio.gather(*(one(name, running) for name in chosen))
        finally:
            for server in started.values():
                server.stop()
            names.server.close()
            names.transport.close()


def differences(one, two, place=""):
    """Places where two records differ. Times, `..._s`, may differ a little."""
    if isinstance(one, dict) and isinstance(two, dict):
        return [found for key in sorted({*one, *two}) if key != "took_s"
                for found in differences(one.get(key), two.get(key), f"{place}.{key}".strip("."))]
    if place.endswith("_s") and isinstance(one, (int, float)) and isinstance(two, (int, float)):
        return [] if abs(one - two) <= max(0.7, 0.25 * max(one, two)) else [place]
    return [] if one == two else [place]


def compare(chosen, runs, ours):
    """Tells in which cases our server does the same. Returns in how many that is not known."""
    unknown = 0
    for name in chosen:
        seen = ours[name]
        if "lab" in seen:
            unknown += 1
            verdict = "THE LAB FAILED"
        elif "skipped" in seen:
            verdict = "skipped"
        elif any(seen.get(key) != value for key, value in EXPECTED[name].items()):
            verdict = "NOT as expected"
        else:
            # What does not repeat with the other program says nothing about ours.
            shaky = set(differences(*(run[name] for run in runs))) if len(runs) > 1 else set()
            verdict = "differs" if set(differences(runs[0][name], seen)) - shaky else "same"
        print(f"ours, {name}: {verdict}")
    return unknown


def show(chosen, ours):
    """Prints what our server did, without anything that tells of the machine."""
    host = socket.gethostname()
    broken = 0
    for name in chosen:
        text = json.dumps(ours[name], sort_keys=True)
        text = re.sub(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", "ID", text, flags=re.IGNORECASE)
        text = re.sub(r"(/[\w.-]+){2,}", "PATH", text)
        text = re.sub(r"\b(?!127\.|0\.0\.0\.0)\d{1,3}(\.\d{1,3}){3}\b", "ADDRESS", text)
        text = text.replace(host, "HOST") if host else text
        broken += "lab" in ours[name]
        wrong = any(ours[name].get(key) != value for key, value in EXPECTED[name].items())
        print(f"{name}{' (NOT as expected)' if wrong else ''}: {text}")
    print(f"{len(chosen)} cases, the lab failed in {broken}")
    return 2 if broken or not chosen else 0


async def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--xray", help="the official program")
    parser.add_argument("--ours", help="our server, to compare")
    parser.add_argument("--show", action="store_true", help="print what our server did; not together with --xray")
    parser.add_argument("--twice", action="store_true", help="tell which cases do not repeat")
    parser.add_argument("--only", default="", help="cases with TEXT in their names")
    parser.add_argument("--record", help="write what was seen to this new file, readable by its owner only")
    parser.add_argument("--limit", type=float, default=75, help="seconds for one case")
    parser.add_argument("--total", type=float, default=240, help="seconds for everything")
    options = parser.parse_args()
    if options.show and (options.xray or not options.ours) or not (options.xray or options.show):
        parser.error("either --xray, or --ours with --show")
    if options.show and options.record or options.ours and not (options.show or options.record):
        parser.error("a comparison is private: --ours goes with --show, or with --xray and --record")
    chosen = [name for name in CASES if options.only in name]
    enough_files()
    record = os.fdopen(os.open(options.record, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") if options.record else None
    runs, ours = [], {}

    def save():
        if record:
            # Later records are never shorter.
            record.seek(0)
            json.dump([*runs, ours] if options.ours else runs, record, indent=1)
            record.flush()

    if options.show:
        async with asyncio.timeout(options.total):
            await run_all(Ours, options.ours, chosen, options.limit, ours, save)
        return show(chosen, ours)
    with record or contextlib.nullcontext():
        async with asyncio.timeout(options.total):
            for _ in range(2 if options.twice else 1):
                runs.append({})
                await run_all(Xray, options.xray, chosen, options.limit, runs[-1], save)
            if options.ours:
                await run_all(Ours, options.ours, chosen, options.limit, ours, save)
    broken = failed = 0
    for name in chosen:
        seen = [run[name] for run in runs]
        if any("lab" in one for one in seen):
            broken += 1
            verdict = "THE LAB FAILED"
        elif any(one.get(key) != value for one in seen for key, value in EXPECTED[name].items()):
            failed += 1
            verdict = "NOT as expected"
        elif len(seen) > 1 and differences(*seen):
            failed += 1
            verdict = "does not repeat"
        else:
            verdict = "ok" if EXPECTED[name] else "written down"
        if record or verdict == "THE LAB FAILED":
            print(f"{name}: {verdict}")
    if options.ours:
        broken += compare(chosen, runs, ours)
    if record:
        print("load average: " + " ".join(f"{load:.0f}" for load in os.getloadavg()) + ", a busy machine makes times useless")
        print(f"{len(chosen)} cases, {failed} not as expected, {broken} failed in the lab")
    print("the lab did not work" if broken or not chosen else "the lab worked")
    return 2 if broken or not chosen else 0


def enough_files():
    """Without them refusals would be the lab's own and look like the server's."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft == resource.RLIM_INFINITY or soft >= FILES:
        return
    if hard != resource.RLIM_INFINITY and hard < FILES:
        print("the lab needs a higher limit of open files")
        sys.exit(2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (FILES, hard))


async def interruptible():
    """A signal ends the run the usual way, so that no server stays behind."""
    this = asyncio.current_task()
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        asyncio.get_running_loop().add_signal_handler(number, this.cancel)
    try:
        return await main()
    except (asyncio.CancelledError, TimeoutError) as error:
        print("stopped: " + ("out of time" if isinstance(error, TimeoutError) else "interrupted"))
        return 2


if __name__ == "__main__":
    sys.exit(asyncio.run(interruptible()))
