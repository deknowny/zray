"""Every server a link may lead to, every kind of link, the same steps; a reference client next to us.

    python3 -I lab/compat.py [--server TEXT]... [--link TEXT]... [--local xray=/path] [--report FILE]

ZRAY and XRAY name the two clients. Clients and servers are black boxes: SOCKS5 in, the link out.
Releases are downloaded into --cache and checked against lab/servers.json; `--local ID=PATH` runs a
program at hand instead. The exit code is 1 when zray fails where the reference works.
"""
import argparse
import asyncio
import gzip
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor

HERE = pathlib.Path(__file__).resolve().parent
NAME = "front.test"
USER, STRANGER = "5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a", "00000000-93f1-4d27-8c6a-1f2e3d4c5b6a"
# Test keys: 32 bytes of 0x42, and the public half of another key (32 bytes of 0x43).
PRIVATE = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI"
PUBLIC = "EyxEK-AQ-9V-cmAzKKp25x_MwVA6riGTJ9FNnJmT9HI"
WRONG_PUBLIC = "ze_YeDqRtEZkDi4flVmds15ISgBxvSGCs7YNCBLBDHA"
SHORT_ID = "c0de"
FLOW = "xtls-rprx-vision"
BIG = 3 * 1024 * 1024
WAIT = 20  # seconds one step may take
STEPS = ("tcp", "half-close", "udp", "idle", "restart", "wrong user", "wrong key")
# Kind of listener, fingerprint, and whether all steps run (otherwise only `tcp`). `-pq`: the
# borrowed site prefers X25519MLKEM768; servers older than that group fail with such a site.
LINKS = [("vision", "chrome", True), ("plain", "chrome", True)] + [
    ("vision", fp, False) for fp in ("firefox", "safari", "android", "edge", "qq", "random")] + [
    ("vision-pq", fp, False) for fp in ("chrome", "firefox", "safari", "edge", "qq")]
PORTS = iter(range(20000, 32000))  # below the ports the system gives to outgoing connections


def free_port():
    for port in PORTS:
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise SystemExit("no free ports")


def fetch(server, cache):
    """The program of a release, checked against its sum."""
    path = cache / server["id"]
    if path.exists():
        return path
    for attempt in range(4):
        try:
            with urllib.request.urlopen(server["url"], timeout=60) as response:
                data = response.read()
            break
        except OSError:
            if attempt == 3:
                raise
            time.sleep(2 ** attempt)
    actual = hashlib.sha256(data).hexdigest()
    if actual != server["sha256"]:
        raise SystemExit(f"{server['id']}: SHA-256 is {actual}, expected {server['sha256']}")
    url, family = server["url"], server["family"]
    if url.endswith(".zip"):
        data = zipfile.ZipFile(io.BytesIO(data)).read(family)
    elif url.endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            item = next(x for x in archive if x.isfile() and x.name.rsplit("/", 1)[-1] == family)
            data = archive.extractfile(item).read()
    elif url.endswith(".gz"):
        data = gzip.decompress(data)
    part = path.with_suffix(".part")
    part.write_bytes(data)
    part.chmod(0o755)
    part.rename(path)
    return path


def is_vision(kind):
    return kind.startswith("vision")


# Server configurations: `ports` maps a kind of listener to its port.

def xray_server(ports, stand):
    def inbound(kind, port):
        user = {"id": USER} | ({"flow": FLOW} if is_vision(kind) else {})
        site = f"127.0.0.1:{stand.site(kind)}"
        return {"listen": "127.0.0.1", "port": port, "protocol": "vless",
                "settings": {"clients": [user], "decryption": "none"},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                    "dest": site, "serverNames": [NAME], "privateKey": PRIVATE, "shortIds": [SHORT_ID]}}}
    return {"log": {"loglevel": "info"}, "inbounds": [inbound(*item) for item in ports.items()],
            # Newer versions keep clients away from the server's own network without the rule.
            "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}


def sing_box_server(ports, stand):
    def inbound(kind, port):
        user = {"uuid": USER} | ({"flow": FLOW} if is_vision(kind) else {})
        return {"type": "vless", "tag": kind, "listen": "127.0.0.1", "listen_port": port, "users": [user],
                "tls": {"enabled": True, "server_name": NAME, "reality": {
                    "enabled": True, "handshake": {"server": "127.0.0.1", "server_port": stand.site(kind)},
                    "private_key": PRIVATE, "short_id": [SHORT_ID]}}}
    return {"log": {"level": "debug"}, "inbounds": [inbound(*item) for item in ports.items()],
            "outbounds": [{"type": "direct"}]}


def mihomo_server(ports, stand):
    def listener(kind, port):
        user = {"username": "u", "uuid": USER} | ({"flow": FLOW} if is_vision(kind) else {})
        return {"name": kind, "type": "vless", "listen": "127.0.0.1", "port": port, "users": [user],
                "reality-config": {"dest": f"127.0.0.1:{stand.site(kind)}", "private-key": PRIVATE,
                                   "short-id": [SHORT_ID], "server-names": [NAME]}}
    return {"mode": "direct", "log-level": "debug", "listeners": [listener(*item) for item in ports.items()]}


def shoes_server(ports, stand):
    def listener(kind, port):
        # It refuses an address as the borrowed site.
        reality = {"private_key": PRIVATE, "short_ids": [SHORT_ID], "dest": f"localhost:{stand.site(kind)}",
                   "protocol": {"type": "vless", "user_id": USER, "udp_enabled": True}}
        if is_vision(kind):
            reality["vision"] = True
        return {"address": f"127.0.0.1:{port}", "protocol": {"type": "tls", "reality_targets": {NAME: reality}}}
    return [listener(*item) for item in ports.items()]


FAMILIES = {
    "xray": (xray_server, lambda program, config, home: [program, "run", "-c", config]),
    "sing-box": (sing_box_server, lambda program, config, home: [program, "run", "-c", config, "-D", home]),
    "mihomo": (mihomo_server, lambda program, config, home: [program, "-f", config, "-d", home]),
    "shoes": (shoes_server, lambda program, config, home: [program, "--threads", "2", "--no-reload", config]),
}


def share_link(kind, port, fp, user=USER, key=PUBLIC):
    flow = f"&flow={FLOW}" if is_vision(kind) else ""
    return (f"vless://{user}@127.0.0.1:{port}?encryption=none&type=tcp&security=reality&sni={NAME}"
            f"&pbk={key}&sid={SHORT_ID}&fp={fp}{flow}#x")


def xray_client(kind, port, fp, listen, user=USER, key=PUBLIC):
    account = {"id": user, "encryption": "none"} | ({"flow": FLOW} if is_vision(kind) else {})
    return {"log": {"loglevel": "info"},
            "inbounds": [{"listen": "127.0.0.1", "port": listen, "protocol": "socks",
                          "settings": {"udp": True, "ip": "127.0.0.1"}}],
            "outbounds": [{"protocol": "vless",
                           "settings": {"vnext": [{"address": "127.0.0.1", "port": port, "users": [account]}]},
                           "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
                               "serverName": NAME, "publicKey": key, "shortId": SHORT_ID, "fingerprint": fp}}}]}


class Process:
    """A program with its log; it is ready when `port` answers."""

    def __init__(self, name, command, port, folder):
        self.name, self.command, self.port = name, [str(x) for x in command], port
        self.log = folder / f"{name}.log"
        self.child = None

    async def start(self):
        with open(self.log, "ab") as log:
            self.child = subprocess.Popen(self.command, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        for _ in range(200):
            await asyncio.sleep(0.05)
            if self.child.poll() is not None:
                break
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", self.port)
                writer.close()
                return self
            except OSError:
                continue
        raise RuntimeError(f"{self.name} did not start: {self.tail()}")

    def tail(self, size=700):
        return self.log.read_text(errors="replace")[-size:].strip()

    def stop(self):
        if self.child:
            self.child.kill()
            self.child.wait()
            self.child = None


class Stand:
    """What stands behind the servers: echoes, a small HTTP target and the site REALITY borrows."""

    async def start(self, folder):
        cert, key = str(folder / "c.pem"), str(folder / "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", key, "-out", cert, "-days", "3", "-subj", f"/CN={NAME}",
                        "-addext", f"subjectAltName=DNS:{NAME}"], check=True, capture_output=True)
        contexts = [ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) for _ in range(2)]
        for context in contexts:
            context.load_cert_chain(cert, key)
            context.set_alpn_protocols(["h2", "http/1.1"])
        contexts[0].set_ecdh_curve("X25519")  # and no other group
        self.servers = [await asyncio.start_server(*args, "127.0.0.1", 0, **more) for args, more in (
            ((self.front,), {"ssl": contexts[0]}), ((self.front,), {"ssl": contexts[1]}), ((self.echo,), {}), ((self.http,), {}))]
        self.old_site, self.new_site, self.echo_port, self.http_port = (s.sockets[0].getsockname()[1] for s in self.servers)
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            UdpEcho, local_addr=("127.0.0.1", 0))
        self.udp_port = transport.get_extra_info("sockname")[1]
        return self

    def site(self, kind):
        return self.new_site if kind.endswith("-pq") else self.old_site

    @staticmethod
    async def front(reader, writer):
        try:
            if await reader.read(1000):
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
        except OSError:
            pass
        writer.close()

    @staticmethod
    async def echo(reader, writer):
        """Sends everything back; the end of the input ends the output."""
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        writer.close()

    @staticmethod
    async def http(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        writer.close()


class UdpEcho(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        self.transport.sendto(data, address)


class Inbox(asyncio.DatagramProtocol):
    def __init__(self):
        self.queue = asyncio.Queue()

    def datagram_received(self, data, address):
        self.queue.put_nowait(data)


class Failed(Exception):
    pass


async def socks(port, command, target):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"\x05\x01\x00")
    await reader.readexactly(2)
    writer.write(bytes([5, command, 0, 1, 127, 0, 0, 1]) + target.to_bytes(2, "big"))
    answer = await reader.readexactly(10)
    if answer[1]:
        writer.close()
        raise Failed(f"SOCKS answer {answer[1]}")
    return reader, writer, int.from_bytes(answer[8:], "big")


# The steps. Each gets the client's SOCKS port and the stand.

async def there_and_back(port, stand):
    """3 MB in writes of many sizes, both ways at once."""
    reader, writer, _ = await socks(port, 1, stand.echo_port)
    data = bytes(i % 251 for i in range(251)) * (BIG // 251)

    async def send():
        place, sizes = 0, [1, 2, 700, 7916, 7917, 16384, 16385, 100_000]
        while place < len(data):
            size = sizes[0]
            sizes.append(sizes.pop(0))
            writer.write(data[place:place + size])
            await writer.drain()
            place += size

    sending = asyncio.create_task(send())
    try:
        back = await reader.readexactly(len(data))
        await sending
    finally:
        sending.cancel()
        writer.close()
    if back != data:
        raise Failed("other bytes came back")


async def half_close(port, stand):
    reader, writer, _ = await socks(port, 1, stand.echo_port)
    writer.write(b"h" * 100_000)
    writer.write_eof()
    back = await reader.read(-1)
    writer.close()
    if len(back) != 100_000:
        raise Failed(f"{len(back)} of 100000 bytes after our end")


async def datagrams(port, stand):
    _, control, relay = await socks(port, 3, 0)
    transport, inbox = await asyncio.get_running_loop().create_datagram_endpoint(
        Inbox, remote_addr=("127.0.0.1", relay))
    head = b"\0\0\0\x01\x7f\0\0\x01" + stand.udp_port.to_bytes(2, "big")
    try:
        for size in (1, 164, 1200, 7000):
            payload = bytes([size % 256]) * size
            transport.sendto(head + payload)
            try:
                answer = await asyncio.wait_for(inbox.queue.get(), 6)
            except TimeoutError:
                raise Failed(f"no answer to {size} bytes") from None
            if answer != head + payload:
                raise Failed(f"another answer to {size} bytes")
    finally:
        transport.close()
        control.close()


async def ping(port, stand, silence=0):
    reader, writer, _ = await socks(port, 1, stand.echo_port)
    try:
        for word in (b"before", b"afters")[:2 if silence else 1]:
            writer.write(word)
            if await reader.readexactly(6) != word:
                raise Failed("other bytes came back")
            if silence and word == b"before":
                await asyncio.sleep(silence)
    finally:
        writer.close()


async def verdict(step, limit=WAIT):
    try:
        await asyncio.wait_for(step, limit)
        return "ok"
    except TimeoutError:
        return "hangs"
    except asyncio.IncompleteReadError as error:
        return f"closed after {len(error.partial)} bytes"
    except (OSError, Failed) as error:
        return str(error) or type(error).__name__


class Cell:
    """One client against one listener of one server."""

    def __init__(self, lab, core, server, kind, fp, full, port, folder):
        self.lab, self.core, self.server, self.kind, self.fp, self.full = lab, core, server, kind, fp, full
        self.port, self.folder = port, folder
        self.name = f"{core}-{kind}-{fp}"
        self.result = {}
        self.client = None

    async def run_client(self, name, **changes):
        listen = free_port()
        path = self.folder / f"{name}.conf"
        if self.core == "zray":
            path.write_text(share_link(self.kind, self.port, self.fp, **changes) + "\n")
            command = [self.lab.zray, "run", "-links", path, "-listen", f"127.0.0.1:{listen}"]
        else:
            path = path.with_suffix(".json")
            path.write_text(json.dumps(xray_client(self.kind, self.port, self.fp, listen, **changes)))
            command = [self.lab.xray, "run", "-c", path]
        return await Process(name, command, listen, self.folder).start()

    async def work(self):
        if self.full:
            return await self.all_steps()
        async with self.lab.short:  # few clients at a time: memory
            await self.all_steps()
            if self.client:
                self.client.stop()
                self.client = None

    async def all_steps(self):
        try:
            self.client = await self.run_client(self.name)
        except RuntimeError as error:
            self.result["tcp"] = str(error)
            return
        port, stand = self.client.port, self.lab.stand
        idle = asyncio.create_task(verdict(ping(port, stand, self.lab.idle), self.lab.idle + WAIT)) \
            if self.full else None
        async with self.lab.busy:  # large transfers of few cells at a time
            self.result["tcp"] = await verdict(there_and_back(port, stand))
        if not is_ok(self.result["tcp"]):  # the other steps would only repeat it
            if self.core == "zray":
                self.result["tcp"] += f" ({(await self.check())[1]})"
            if idle:
                idle.cancel()
            self.full = False
        if self.full:
            self.result["half-close"] = await verdict(half_close(port, stand))
            self.result["udp"] = await verdict(datagrams(port, stand), 30)
            self.result["wrong user"] = await self.refusal("user", user=STRANGER)
            self.result["wrong key"] = await self.refusal("key", key=WRONG_PUBLIC)
            self.result["idle"] = await idle

    async def check(self, **changes):
        """`zray check`: whether a request got through, and why not."""
        path = self.folder / f"{self.name}-check"
        path.write_text(share_link(self.kind, self.port, self.fp, **changes) + "\n")
        child = await asyncio.create_subprocess_exec(
            str(self.lab.zray), "check", str(path), "-tries", "1", "-timeout", "15",
            "-url", f"http://127.0.0.1:{self.lab.stand.http_port}/", stdout=asyncio.subprocess.PIPE)
        line = json.loads((await child.communicate())[0])
        return bool(line["ok"]), "" if line["ok"] else f"{line['stage']}: {line['reason']}"

    async def refusal(self, what, **changes):
        """Refused soon and, by zray, with a reason: `ok (stage: reason)`."""
        if self.core == "zray":
            got_in, reason = await self.check(**changes)
            return "let in" if got_in else f"hangs ({reason})" if "time" in reason else f"ok ({reason})"
        client = await self.run_client(f"{self.name}-wrong-{what}", **changes)
        got = await verdict(ping(client.port, self.lab.stand), 15)
        client.stop()
        return "let in" if got == "ok" else "hangs" if got == "hangs" else "ok"

    async def after_restart(self):
        """The same client after its server was started again: requests until one works."""
        if not self.full or not self.client:
            return
        for attempt in range(8):
            got = await verdict(ping(self.client.port, self.lab.stand), 3)
            if got == "ok":
                break
            await asyncio.sleep(0.5)
        self.result["restart"] = got if got != "ok" or not attempt else f"ok (try {attempt + 1})"


class Lab:
    def __init__(self, options, folder):
        self.options, self.folder = options, folder
        self.zray, self.xray = os.environ.get("ZRAY"), os.environ.get("XRAY") or shutil.which("xray")
        self.idle = options.idle
        self.busy, self.short = asyncio.Semaphore(3), asyncio.Semaphore(6)

    async def test(self, server, program):
        folder = self.folder / server["id"]
        folder.mkdir()
        links = [x for x in LINKS if not self.options.link or any(t in f"{x[0]}-{x[1]}" for t in self.options.link)]
        ports = {kind: free_port() for kind in dict.fromkeys(x[0] for x in links)}
        config, command = FAMILIES[server["family"]]
        path = folder / "server.json"
        path.write_text(json.dumps(config(ports, self.stand)))
        process = Process("server", command(program, path, folder), next(iter(ports.values())), folder)
        cores = [core for core, program in (("zray", self.zray), ("xray", self.xray)) if program]
        cells = [Cell(self, core, server, *link, ports[link[0]], folder) for link in links for core in cores]
        try:
            await process.start()
            await asyncio.gather(*(cell.work() for cell in cells))
            process.stop()
            await process.start()
            await asyncio.gather(*(cell.after_restart() for cell in cells))
            error = None
        except RuntimeError as caught:
            error = str(caught)
        finally:
            process.stop()
            for cell in cells:
                if cell.client:
                    cell.client.stop()
        return {"server": server, "error": error, "log": process.tail(1500), "cells": cells}


def is_ok(verdict):
    return verdict.startswith("ok")


def report(results):
    """A row per server and link, and what is ours to mend."""
    lines, ours = [], []
    lines += ["| server | used by | link | fp | " + " | ".join(STEPS) + " |", "|---" * (4 + len(STEPS)) + "|"]
    for result in results:
        server = result["server"]
        if result["error"]:
            lines.append(f"| {server['id']} | {server['seen']} | did not start |")
            ours.append(f"{server['id']}: {result['error']}")
            continue
        by = {(c.kind, c.fp, c.core): c.result for c in result["cells"]}
        for kind, fp in dict.fromkeys((c.kind, c.fp) for c in result["cells"]):
            zray, xray = by.get((kind, fp, "zray")), by.get((kind, fp, "xray"))
            row = []
            for step in STEPS:
                a, b = (zray or {}).get(step), (xray or {}).get(step)
                if a is None and b is None:
                    row.append("")
                    continue
                note = a if b is None or (b and is_ok(b)) else f"{a}; reference: {b}"
                row.append(re.sub(r"[|\n]", " ", note or f"reference: {b}")[:160])
                if a and not is_ok(a) and (b is None or is_ok(b)):
                    ours.append(f"{server['id']} {kind} {fp}, {step}: {a}")
            lines.append(f"| {server['id']} | {server['seen']} | {kind} | {fp} | " + " | ".join(row) + " |")
    return "\n".join(lines), ours


async def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--server", action="append", default=[], help="only servers whose id contains TEXT")
    parser.add_argument("--link", action="append", default=[], help="only links whose name contains TEXT")
    parser.add_argument("--local", action="append", default=[], metavar="ID=PATH")
    parser.add_argument("--cache", default=os.path.expanduser("~/.cache/zray-compat"))
    parser.add_argument("--idle", type=int, default=30, help="seconds of silence on an open connection")
    parser.add_argument("--report", help="also write the table here")
    options = parser.parse_args()
    local = dict(item.split("=", 1) for item in options.local)
    if local:
        servers = [{"id": name, "family": name, "seen": ""} for name in local]
    else:
        servers = [x for x in json.loads((HERE / "servers.json").read_text())
                   if not options.server or any(text in x["id"] for text in options.server)]
    if not servers:
        raise SystemExit("no such server")
    started = time.monotonic()
    cache = pathlib.Path(options.cache)
    if not local:
        cache.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(6) as pool:
        programs = list(pool.map(lambda x: local.get(x["id"]) or fetch(x, cache), servers))
    print(f"{len(servers)} servers ready after {time.monotonic() - started:.0f} s", flush=True)
    with tempfile.TemporaryDirectory(prefix="zray-compat-") as folder:
        lab = Lab(options, pathlib.Path(folder))
        lab.stand = await Stand().start(lab.folder)
        slots = asyncio.Semaphore(12)

        async def one(server, program):
            async with slots:
                return await lab.test(server, program)

        results = await asyncio.gather(*(one(*pair) for pair in zip(servers, programs)))
    table, ours = report(results)
    print(table)
    for result in results:
        if any(line.startswith(result["server"]["id"] + " ") for line in ours):
            print(f"\n--- {result['server']['id']}\n{result['log']}")
    if options.report:
        pathlib.Path(options.report).write_text(table + "\n")
    print(f"\n{len(ours)} to mend, {time.monotonic() - started:.0f} s\n" + "\n".join(ours))
    return bool(ours)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
