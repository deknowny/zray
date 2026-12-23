"""Proxy clients on the same links and the same bad networks.

    python3 -I lab/bench.py xray|shoes|zray|zray-bare [scenario ...]

A client is only run as a black box: SOCKS5 in, the link out. Every number is measured from the
application's side of SOCKS. `none` means: nothing happened within the scenario's wait.
"""
import asyncio
import json
import os
import re
import signal
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from badnet import Link  # noqa: E402

XRAY = os.environ.get("XRAY", "/opt/homebrew/bin/xray")
BUILT = os.environ.get("ZRAY", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "target", "release"))
SHOES = os.environ.get("SHOES", "shoes")
NAME = "front.test"
PROBE = "10.9.9.9"  # shoes refuses to probe loopback; the server leads this address to the target
BODY = bytes(range(251)) * 100_000  # every byte of an answer is known: a spliced one is checked too
PATIENCE = 12  # seconds the application itself waits for an answer before it starts over


def run(*args):
    return subprocess.run(args, capture_output=True, text=True, check=True).stdout


# Ports of this process only, below those the system hands out: between the check and the start of
# the client another process must not take it.
# "3": three connections of XHTTP, one request on each in turn. Empty: what each client does itself.
CONNECTIONS = os.environ.get("CONNECTIONS", "")
SLOT = int(os.environ.get("SLOT", "0"))
PORTS = iter(range(10000 + 1000 * SLOT, 11000 + 1000 * SLOT))


async def free_port():
    for port in PORTS:
        try:
            server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", port)
        except OSError:
            continue
        server.close()
        return port
    raise SystemExit("no free port")


async def target(reader, writer):
    """HTTP: /N answers N bytes; /drip sends 100 bytes every 100 ms."""
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            path = head.split(b" ")[1].decode()[1:]
            if path == "drip":
                writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                while True:
                    writer.write(b"d" * 100)
                    await writer.drain()
                    await asyncio.sleep(0.1)
            if head.startswith(b"PUT"):
                left = int(path)
                while left:
                    left -= len(await reader.read(min(left, 65536))) or left
                path = "0"
            size = int(path)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + BODY[:size])
            await writer.drain()
    except (OSError, asyncio.IncompleteReadError, ValueError):
        writer.close()


async def front(reader, writer):
    """The site REALITY borrows: it only has to finish TLS."""
    try:
        await reader.read(1000)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
    except OSError:
        pass
    writer.close()


class Lab:
    def __init__(self, folder):
        self.folder = folder
        self.children = []
        self.uuid = run(XRAY, "uuid").strip()
        keys = [line.split(":", 1)[1].strip() for line in run(XRAY, "x25519").splitlines() if ":" in line]
        self.private, self.public = keys[0], keys[1]

    async def start(self):
        cert, key = os.path.join(self.folder, "c.pem"), os.path.join(self.folder, "k.pem")
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", key, "-out", cert, "-days", "3", "-subj", f"/CN={NAME}",
            "-addext", f"subjectAltName=DNS:{NAME}")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.set_alpn_protocols(["h2", "http/1.1"])
        site = await asyncio.start_server(front, "127.0.0.1", 0, ssl=context)
        app = await asyncio.start_server(target, "127.0.0.1", 0, backlog=512)
        self.site_port = site.sockets[0].getsockname()[1]
        self.app_port = app.sockets[0].getsockname()[1]
        self.server_ports = {}
        inbounds = []
        for kind in ("vision", "plain", "xhttp"):
            port = self.server_ports[kind] = await free_port()
            user = {"id": self.uuid}
            if kind == "vision":
                user["flow"] = "xtls-rprx-vision"
            stream = {"network": "xhttp" if kind == "xhttp" else "raw", "security": "reality",
                      "realitySettings": {"target": f"127.0.0.1:{self.site_port}", "serverNames": [NAME],
                                          "privateKey": self.private, "shortIds": ["ab12"]}}
            if kind == "xhttp":
                stream["xhttpSettings"] = {"path": "/x"}
            inbounds.append({"listen": "127.0.0.1", "port": port, "protocol": "vless",
                             "settings": {"clients": [user], "decryption": "none"}, "streamSettings": stream})
        await self.spawn_xray("server", {
            "log": {"loglevel": "warning"}, "inbounds": inbounds,
            "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}},
                          {"tag": "probe", "protocol": "freedom", "settings": {
                              "redirect": f"127.0.0.1:{self.app_port}", "finalRules": [{"action": "allow"}]}}],
            "routing": {"rules": [{"type": "field", "ip": [PROBE], "outboundTag": "probe"}]}}, self.server_ports["xhttp"])

    async def spawn(self, name, args, port):
        log = open(os.path.join(self.folder, name + ".log"), "w")
        child = subprocess.Popen(args, stdout=log, stderr=log)
        self.children.append(child)
        for _ in range(100):
            await asyncio.sleep(0.05)
            if child.poll() is not None:
                break
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.close()
                return child
            except OSError:
                continue
        raise SystemExit(f"{name} did not start:\n" + open(log.name).read()[-2000:])

    async def spawn_xray(self, name, config, port):
        path = os.path.join(self.folder, name + ".json")
        with open(path, "w") as file:
            json.dump(config, file)
        return await self.spawn(name, [XRAY, "run", "-c", path], port)

    def xray_out(self, tag, link, kind, fp, mux):
        user = {"id": self.uuid, "encryption": "none"}
        if kind == "vision":
            user["flow"] = "xtls-rprx-vision"
        stream = {"network": "xhttp" if kind == "xhttp" else "raw", "security": "reality",
                  "realitySettings": {"serverName": NAME, "publicKey": self.public, "shortId": "ab12",
                                      "fingerprint": fp}}
        if kind == "xhttp":
            stream["xhttpSettings"] = {"path": "/x"}
            if CONNECTIONS:
                stream["xhttpSettings"]["extra"] = {"xmux": {"maxConnections": int(CONNECTIONS)}}
        out = {"tag": tag, "protocol": "vless", "streamSettings": stream,
               "settings": {"vnext": [{"address": "127.0.0.1", "port": link.port, "users": [user]}]}}
        if mux:
            out["mux"] = {"enabled": True, "concurrency": 8}
        return out

    async def client(self, core, links, kind="vision", fp="chrome", mux=False, balancer=False):
        """Starts a client over `links`; returns (process, socks port)."""
        port = await free_port()
        if core in ("zray", "zray-bare"):
            path = os.path.join(self.folder, f"links{port}")
            with open(path, "w") as file:
                file.writelines(self.link(link, kind, fp) + "\n" for link in links)
            command = [os.path.join(BUILT, "zray-pilot-lab"), path, str(port)]
            if core == "zray-bare":  # one link, no pilot
                command = [os.path.join(BUILT, "zray"), "run", "-links", path, "-listen", f"127.0.0.1:{port}"]
            return await self.spawn(f"client{port}", command, port), port
        if core == "shoes":
            path = os.path.join(self.folder, f"client{port}.yaml")
            with open(path, "w") as file:
                json.dump(self.shoes_config(links, port, kind, balancer), file)
            return await self.spawn(f"client{port}", [SHOES, "--no-reload", path], port), port
        outs = [self.xray_out(f"out{i}", link, kind, fp, mux) for i, link in enumerate(links)]
        config = {"log": {"loglevel": "warning"},
                  "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": True}}],
                  "outbounds": outs}
        if balancer:
            config["burstObservatory"] = {"subjectSelector": ["out"], "pingConfig": {
                "destination": f"http://127.0.0.1:{self.app_port}/0", "interval": "10s", "sampling": 2, "timeout": "5s"}}
            config["routing"] = {"balancers": [{"tag": "b", "selector": ["out"], "strategy": {"type": "leastPing"},
                                                "fallbackTag": "out0"}],
                                 "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "b"}]}
        return await self.spawn_xray(f"client{port}", config, port), port

    def shoes_config(self, links, port, kind, balancer):
        """Its hello cannot be chosen, and its mux (h2mux) is not one Xray's server speaks: `plain`
        goes without."""
        def hop(link):
            inner = {"type": "vless", "user_id": self.uuid}
            if kind == "xhttp":
                inner = {"type": "xhttp", "path": "/x", "protocol": inner}
            return {"name": link.name, "address": f"127.0.0.1:{link.port}", "protocol": {
                "type": "reality", "public_key": self.public, "short_id": "ab12", "sni_hostname": NAME,
                "vision": kind == "vision", "protocol": inner}}

        group = {"client_group": "servers", "client_chains": [{"chain": [hop(link)]} for link in links]}
        if balancer:
            group |= {"type": "url-test", "url": f"http://{PROBE}/0", "interval": 10,
                      "timeout": 5000, "tolerance": 50, "lazy": False}
        return [group, {"address": f"127.0.0.1:{port}", "protocol": {"type": "socks", "udp_enabled": True},
                        "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": "servers"}]}]

    def link(self, link, kind, fp):
        """The same server as a share link."""
        extra = {"vision": "&type=tcp&flow=xtls-rprx-vision", "plain": "&type=tcp", "xhttp": "&type=xhttp&path=%2Fx"}
        if CONNECTIONS:
            extra["xhttp"] += "&extra=" + urllib.parse.quote(json.dumps({"xmux": {"maxConnections": int(CONNECTIONS)}}))
        return (f"vless://{self.uuid}@127.0.0.1:{link.port}?encryption=none&security=reality&sni={NAME}"
                f"&pbk={self.public}&sid=ab12&fp={fp}{extra[kind]}#{link.name}")

    def change_network(self, core, child, link):
        """The phone tells an application about it; Xray takes no such message."""
        link.change_network()
        if core == "zray":
            child.send_signal(signal.SIGUSR1)

    def stop(self, child):
        child.kill()
        child.wait()
        self.children.remove(child)


async def open_app(socks, port):
    reader, writer = await asyncio.open_connection("127.0.0.1", socks)
    writer.write(b"\x05\x01\x00")
    await reader.readexactly(2)
    writer.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big"))
    answer = await reader.readexactly(10)
    if answer[1]:
        raise OSError(f"socks {answer[1]}")
    return reader, writer


async def get(lab, socks, size, wait, put=False):
    """One request as an application makes it: outcome, first byte and end in seconds."""
    start = time.monotonic()
    result = {"ok": False, "first": None, "bytes": 0}
    writer = None

    async def go():
        nonlocal writer
        reader, writer = await open_app(socks, lab.app_port)
        writer.write(b"%s /%d HTTP/1.1\r\nHost: t\r\n\r\n" % (b"PUT" if put else b"GET", size))
        if put:
            writer.write(os.urandom(size))
            await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        result["first"] = round(time.monotonic() - start, 3)
        assert b"200" in head
        while not put and result["bytes"] < size:
            data = await reader.read(65536)
            if not data:
                raise OSError("closed early")
            if data != BODY[result["bytes"]:result["bytes"] + len(data)]:
                raise OSError("wrong bytes")
            result["bytes"] += len(data)
        result["ok"] = True

    try:
        await asyncio.wait_for(go(), wait)
        result["end"] = "done"
    except TimeoutError:
        result["end"] = "none"
    except (OSError, asyncio.IncompleteReadError) as error:
        result["end"] = f"error: {error or type(error).__name__}"[:60]
    if writer:
        writer.close()
    result["took"] = round(time.monotonic() - start, 3)
    return result


async def recovered(lab, socks, wait):
    """Seconds until a new request works, retried every second as an application does."""
    start, tries = time.monotonic(), 0
    while time.monotonic() - start < wait:
        tries += 1
        if (await get(lab, socks, 1000, 5))["ok"]:
            return {"after": round(time.monotonic() - start, 2), "tries": tries}
        await asyncio.sleep(1)
    return {"after": None, "tries": tries}


def memory(child):
    return round(int(run("ps", "-o", "rss=", "-p", str(child.pid))) / 1024, 1)


def cpu_seconds(child):
    """Processor time of a client so far, Linux only."""
    try:
        with open(f"/proc/{child.pid}/stat") as file:
            fields = file.read().rsplit(")", 1)[1].split()
    except OSError:
        return 0.0
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def seen(link):
    return {**{k: v for k, v in link.events.items()}, "peak_handshakes": link.peak_handshakes}


async def scenario_clean(lab, core, wait):
    out = {}
    for kind, mux in kinds(core):
        link = await Link(kind, lab.server_ports[kind]).start()
        link.delay = 0.03
        child, socks = await lab.client(core, [link], kind, mux=mux)
        one = await get(lab, socks, 1000, wait)
        two = await get(lab, socks, 1000, wait)
        big = await get(lab, socks, 20_000_000, wait)
        out[kind] = {"first": one["first"], "second": two["first"], "20MB": big["took"], "ok": big["ok"],
                     "rss_mb": memory(child), "net": seen(link)}
        lab.stop(child)
    return out


async def scenario_speed(lab, core, wait):
    """20 MB again and again: with a 60 ms round trip and with none, where only the work counts."""
    out = {}
    for kind, mux in kinds(core):
        for delay in (0.03, 0.0):
            link = await Link(kind, lab.server_ports[kind]).start()
            link.delay = delay
            child, socks = await lab.client(core, [link], kind, mux=mux)
            took, cpu = [], cpu_seconds(child)
            for _ in range(int(os.environ.get("SPEED", "5"))):
                answer = await get(lab, socks, 20_000_000, wait)
                took.append(answer["took"] if answer["ok"] else wait)
            took.sort()
            out[f"{kind}/rtt{int(delay * 2000)}"] = {
                "20MB": took[len(took) // 2], "best": took[0], "worst": took[-1],
                "cpu_ms_each": round((cpu_seconds(child) - cpu) * 1000 / len(took), 1), "rss_mb": memory(child)}
            lab.stop(child)
    return out


async def scenario_freeze(lab, core, wait):
    """Silence after 16 KB from the server: a 200 KB answer."""
    async def case(kind, mux):
        link = await Link(kind, lab.server_ports[kind]).start()
        link.freeze_after = 16_384
        child, socks = await lab.client(core, [link], kind, mux=mux)
        one = await get(lab, socks, 200_000, wait)
        result = {**one, "new_requests": await recovered(lab, socks, 30), "net": seen(link)}
        lab.stop(child)
        return result

    return await each(kinds(core), case)


async def scenario_freeze_spare(lab, core, wait):
    """The first link freezes, the second is fine; the subscription has both."""
    if core == "zray-bare":
        return {"skipped": "one link only"}
    bad = await Link("bad", lab.server_ports["vision"]).start()
    good = await Link("good", lab.server_ports["vision"]).start()
    bad.freeze_after, good.delay = 16_384, 0.05
    child, socks = await lab.client(core, [bad, good], balancer=True)
    await asyncio.sleep(12)
    results = [await get(lab, socks, 200_000, 10) for _ in range(5)]
    lab.stop(child)
    return {"ok": sum(r["ok"] for r in results), "of": 5, "took": [r["took"] for r in results],
            "bad": seen(bad), "good": seen(good)}


async def scenario_hello(lab, core, wait):
    """A hello that does not fit one segment loses its tail."""
    async def case(fp):
        link = await Link(fp, lab.server_ports["vision"]).start()
        link.cut_hello_over = 1400
        child, socks = await lab.client(core, [link], fp=fp)
        result = {**await get(lab, socks, 1000, wait), "net": seen(link)}
        lab.stop(child)
        return result

    return await each(HELLOS if core != "shoes" else ["its own"], case)


async def scenario_burst(lab, core, wait):
    """A page opens 12 connections at once."""
    return await twelve(lab, core, wait, 0)


async def scenario_ban(lab, core, wait):
    """The same where over 3 handshakes at once is a 120 s ban."""
    async def case(kind, mux):
        return await twelve(lab, core, wait, 3, only=(kind, mux))

    parts = await each(kinds(core), case)
    return {name: value for kind, part in parts.items()
            for name, value in (part if "error" not in part else {kind: part}).items()}


async def twelve(lab, core, wait, *limits, only=None):
    out = {}
    for kind, mux in [only] if only else kinds(core):
        for limit in limits:
            link = await Link(kind, lab.server_ports[kind]).start()
            link.delay, link.handshake_limit = 0.03, limit
            child, socks = await lab.client(core, [link], kind, mux=mux)
            results = await asyncio.gather(*(get(lab, socks, 5000, wait) for _ in range(12)))
            out[f"{kind}/limit{limit}"] = {"ok": sum(r["ok"] for r in results), "of": 12,
                                           "slowest": max(r["took"] for r in results), "net": seen(link)}
            if limit:  # the same client once the ban is over: did it learn?
                link.banned_until = 0.0
                await asyncio.sleep(1)
                before = seen(link).get("hello", 0)
                again = await asyncio.gather(*(get(lab, socks, 5000, wait) for _ in range(12)))
                out[f"{kind}/limit{limit}/again"] = {
                    "ok": sum(r["ok"] for r in again), "of": 12, "slowest": max(r["took"] for r in again),
                    "net": {"hello": seen(link).get("hello", 0) - before}}
            lab.stop(child)
    return out


async def scenario_switch(lab, core, wait):
    """Wi-Fi to LTE: open connections go silent, new ones work."""
    async def case(kind, mux):
        link = await Link(kind, lab.server_ports[kind]).start()
        child, socks = await lab.client(core, [link], kind, mux=mux)
        reader, writer = await open_app(socks, lab.app_port)
        writer.write(b"GET /drip HTTP/1.1\r\n\r\n")
        await asyncio.wait_for(reader.readexactly(1000), wait)
        lab.change_network(core, child, link)
        start = time.monotonic()

        async def old_stream():
            try:
                while await reader.read(65536):
                    pass
            except OSError:
                pass
            return round(time.monotonic() - start, 2)

        old = asyncio.create_task(asyncio.wait_for(old_stream(), wait))
        new = await recovered(lab, socks, wait)
        try:
            ended = await old
        except TimeoutError:
            ended = None
        result = {"new_requests": new, "old_stream_ended": ended, "net": seen(link)}
        writer.close()
        lab.stop(child)
        return result

    return await each(kinds(core), case)


async def scenario_media(lab, core, wait):
    """Photos as the messenger moves them: 8 connections at once, 512 KB each, 30 ms one way."""
    out = {}
    for kind, mux in kinds(core):
        for put in (False, True):
            link = await Link(kind, lab.server_ports[kind]).start()
            link.delay = 0.03
            child, socks = await lab.client(core, [link], kind, mux=mux)
            results = await asyncio.gather(*(get(lab, socks, 524_288, wait, put) for _ in range(8)))
            out[f"{kind}/{'up' if put else 'down'}"] = {
                "ok": sum(r["ok"] for r in results), "of": 8, "slowest": max(r["took"] for r in results),
                "rss_mb": memory(child), "net": seen(link)}
            lab.stop(child)
    return out


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        self.transport.sendto(data, address)


class Ear(asyncio.DatagramProtocol):
    def __init__(self):
        self.heard = {}

    def datagram_received(self, data, address):
        self.heard.setdefault(int.from_bytes(data[10:14], "big"), time.monotonic())


async def scenario_call(lab, core, wait):
    """A call: 50 packets a second for 20 s, the network changes after 5 s."""
    out = {}
    for kind, mux in kinds(core):
        if mux:
            continue
        link = await Link(kind, lab.server_ports[kind]).start()
        link.delay = 0.03
        child, socks = await lab.client(core, [link], kind, mux=mux)
        loop = asyncio.get_running_loop()
        echo, _ = await loop.create_datagram_endpoint(Echo, local_addr=("127.0.0.1", 0))
        port = echo.get_extra_info("sockname")[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", socks)
        writer.write(b"\x05\x01\x00")
        await reader.readexactly(2)
        writer.write(b"\x05\x03\x00\x01" + bytes(6))
        answer = await reader.readexactly(10)
        ear, handler = await loop.create_datagram_endpoint(
            Ear, remote_addr=("127.0.0.1", int.from_bytes(answer[8:10], "big")))
        sent = {}
        head = b"\0\0\0\x01\x7f\0\0\x01" + port.to_bytes(2, "big")
        for number in range(1000):
            if number == 250:
                lab.change_network(core, child, link)
                changed = time.monotonic()
            sent[number] = time.monotonic()
            ear.sendto(head + number.to_bytes(4, "big") + bytes(160))
            await asyncio.sleep(0.02)
        await asyncio.sleep(1)
        before = [handler.heard[n] - sent[n] for n in range(250) if n in handler.heard]
        after = [at for n, at in handler.heard.items() if n >= 250]
        out[kind] = {"before": len(before), "of": 250,
                     "rtt_ms": round(sorted(before)[len(before) // 2] * 1000) if before else None,
                     "voice_back_after": round(min(after) - changed, 2) if after else None, "net": seen(link)}
        for each in (writer, ear, echo):
            each.close()
        lab.stop(child)
    return out


async def scenario_wake(lab, core, wait):
    """Back from the background: idle connections died meanwhile, the first request after it."""
    async def case(kind, mux):
        link = await Link(kind, lab.server_ports[kind]).start()
        link.delay = 0.03
        child, socks = await lab.client(core, [link], kind, mux=mux)
        await get(lab, socks, 1000, wait)
        lab.change_network(core, child, link)
        await asyncio.sleep(2)
        first = await get(lab, socks, 1000, wait)
        result = {**first, "then": None if first["ok"] else await recovered(lab, socks, wait), "net": seen(link)}
        lab.stop(child)
        return result

    return await each(kinds(core), case)


async def scenario_warm(lab, core, wait):
    """The client has been at work: three requests one after another, so its shared connections
    are all there. They go silent; then a new request, after 2 s of rest or at once while a
    stream was running. An application gives each try 5 s and rests 1 s."""
    async def case(name):
        kind, how = name.split("/")
        link = await Link(kind, lab.server_ports[kind]).start()
        link.delay = 0.03
        child, socks = await lab.client(core, [link], kind)
        writer = None
        if how == "load":
            reader, writer = await open_app(socks, lab.app_port)
            writer.write(b"GET /drip HTTP/1.1\r\n\r\n")
            await asyncio.wait_for(reader.readexactly(500), wait)
        for _ in range(3):
            await get(lab, socks, 1000, wait)
        before = link.events["hello"]
        lab.change_network(core, child, link)
        if how == "rest":
            await asyncio.sleep(2)
        result = {**await recovered(lab, socks, wait), "hellos_before": before, "net": seen(link)}
        if writer:
            writer.close()
        lab.stop(child)
        return result

    return await each([f"{kind}/{how}" for kind, mux in kinds(core) if not mux and kind != "plain"
                       for how in ("rest", "load")], case)


async def scenario_session(lab, core, wait):
    """The chats: one connection, a small question every half a second. After 3 s the network
    changes and the client is told, or the connection freezes, or it is reset. Seconds without
    answers."""
    async def case(name):
        kind, how = name.split("/")
        link = await Link("chat", lab.server_ports[kind]).start()
        link.delay = 0.03
        child, socks = await lab.client(core, [link], kind)
        reader, writer = await open_app(socks, lab.app_port)
        gap, broken, reopened = 0.0, None, 0
        start = last = time.monotonic()
        while time.monotonic() - start < wait and (broken is None or not gap):
            if broken is None and last - start > 3:
                broken = last
                if how == "told":
                    lab.change_network(core, child, link)
                elif how == "cut":
                    link.cut_connections()
                else:
                    link.change_network()
            try:
                writer.write(b"GET /1000 HTTP/1.1\r\nHost: t\r\n\r\n")
                async with asyncio.timeout(PATIENCE):
                    await reader.readuntil(b"\r\n\r\n")
                    await reader.readexactly(1000)
                now = time.monotonic()
                if broken is not None:
                    gap = now - broken
                last = now
                await asyncio.sleep(0.5)
            except (OSError, asyncio.IncompleteReadError, TimeoutError):
                writer.close()
                reopened += 1
                reader, writer = await open_app(socks, lab.app_port)
        writer.close()
        lab.stop(child)
        return {"silent_for": round(gap, 2) or None, "app_reopened": reopened, "net": seen(link)}

    return await each([f"{kind}/{how}" for kind, mux in kinds(core) if not mux and kind != "plain"
                       for how in ("told", "silent", "cut")], case)


async def scenario_dead(lab, core, wait):
    """The server's address swallows everything."""
    link = await Link("dead", lab.server_ports["vision"]).start()
    link.dead = True
    child, socks = await lab.client(core, [link])
    out = {**await get(lab, socks, 1000, wait), "net": seen(link)}
    lab.stop(child)
    return out


ALONE = ("clean", "media", "burst", "speed")


async def each(cases, case):
    """Independent cases side by side, each with its own link and client process."""
    async def one(c):
        try:
            return await (case(*c) if isinstance(c, tuple) else case(c))
        except (OSError, asyncio.IncompleteReadError, TimeoutError) as error:
            return {"error": f"{type(error).__name__}: {error}"[:200]}

    results = await asyncio.gather(*(one(c) for c in cases))
    return {(c[0] if isinstance(c, tuple) else c): r for c, r in zip(cases, results)}


HELLOS = ["chrome", "firefox", "safari", "qq", "edge", "ios", "random"]


def all_kinds(core):
    """Transports a client has: zray has no mux yet, shoes no mux of Xray's kind."""
    if core.startswith("zray") and not os.environ.get("ZRAY_XHTTP"):
        return [("vision", False), ("plain", False)]
    return [("vision", False), ("plain", core == "xray"), ("xhttp", False)]


def kinds(core):
    """KINDS="vision xhttp" leaves the rest out."""
    wanted = os.environ.get("KINDS", "").split()
    return [(kind, mux) for kind, mux in all_kinds(core) if not wanted or kind in wanted]


async def main():
    core, names = sys.argv[1], sys.argv[2:]
    wait = float(os.environ.get("WAIT", "60"))
    table = {k.removeprefix("scenario_"): v for k, v in globals().items() if k.startswith("scenario_")}
    with tempfile.TemporaryDirectory() as folder:
        lab = Lab(folder)
        try:
            await lab.start()
            async def one(name):
                try:
                    result = await asyncio.wait_for(table[name](lab, core, wait), 60 + wait * 12)
                except Exception as error:  # one broken scenario must not hide the others
                    result = {"error": f"{type(error).__name__}: {error}"[:300]}
                print(json.dumps({"client": core, "scenario": name, "wait": wait,
                                  "repeat": os.environ.get("REPEAT"), "result": result}), flush=True)

            wanted = names or list(table)
            repeats = int(os.environ.get("REPEATS", "1"))
            for _ in range(repeats):
                for name in wanted:  # these measure speed and memory: nothing else runs meanwhile
                    if name in ALONE:
                        await one(name)
            waiting = [name for name in wanted if name not in ALONE]
            for _ in range(repeats if waiting else 0):  # mostly waiting: one of each at a time
                await asyncio.gather(*(one(name) for name in waiting))
        finally:
            if os.environ.get("LOGS"):
                for name in sorted(os.listdir(folder)):
                    if name.endswith(".log"):
                        text = open(os.path.join(folder, name)).read()
                        print(name, re.sub(r"[0-9a-f-]{36}", "<id>", text)[-1500:], file=sys.stderr)
            for child in lab.children:
                child.kill()
    sys.stdout.flush()
    os._exit(0)  # links left silent on purpose have nothing to finish


if __name__ == "__main__":
    asyncio.run(main())
