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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from badnet import Link  # noqa: E402

XRAY = os.environ.get("XRAY", "/opt/homebrew/bin/xray")
BUILT = os.environ.get("ZRAY", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "target", "release"))
SHOES = os.environ.get("SHOES", "shoes")
NAME = "front.test"
PROBE = "10.9.9.9"  # shoes refuses to probe loopback; the server leads this address to the target
PATIENCE = 12  # seconds the application itself waits for an answer before it starts over


def run(*args):
    return subprocess.run(args, capture_output=True, text=True, check=True).stdout


async def free_port():
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    return port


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
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + os.urandom(size))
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


def seen(link):
    return {**{k: v for k, v in link.events.items()}, "peak_handshakes": link.peak_handshakes}


async def scenario_clean(lab, core, wait):
    out = {}
    for kind, mux in (("vision", False), ("plain", True), ("xhttp", False)):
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

    return await each(KINDS, case)


async def scenario_freeze_spare(lab, core, wait):
    """The first link freezes, the second is fine; the subscription has both."""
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
    """A page opens 12 connections at once; over 3 handshakes at once is a 120 s ban."""
    out = {}
    for kind, mux in (("vision", False), ("plain", True), ("xhttp", False)):
        for limit in (0, 3):
            link = await Link(kind, lab.server_ports[kind]).start()
            link.delay, link.handshake_limit = 0.03, limit
            child, socks = await lab.client(core, [link], kind, mux=mux)
            results = await asyncio.gather(*(get(lab, socks, 5000, wait) for _ in range(12)))
            out[f"{kind}/limit{limit}"] = {"ok": sum(r["ok"] for r in results), "of": 12,
                                           "slowest": max(r["took"] for r in results), "net": seen(link)}
            lab.stop(child)
    return out


async def scenario_switch(lab, core, wait):
    """Wi-Fi to LTE: open connections go silent, new ones work."""
    async def case(kind, mux):
        link = await Link(kind, lab.server_ports[kind]).start()
        child, socks = await lab.client(core, [link], kind, mux=mux)
        reader, writer = await open_app(socks, lab.app_port)
        writer.write(b"GET /drip HTTP/1.1\r\n\r\n")
        await reader.readexactly(1000)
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

    return await each(KINDS, case)


async def scenario_media(lab, core, wait):
    """Photos as the messenger moves them: 8 connections at once, 512 KB each, 30 ms one way."""
    out = {}
    for kind, mux in (("vision", False), ("plain", True), ("xhttp", False)):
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
    for kind, mux in (("vision", False), ("xhttp", False)):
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

    return await each(KINDS, case)


async def scenario_session(lab, core, wait):
    """The chats: one connection, a small question every half a second; the network changes, then
    one that nobody is told about (a frozen connection). Seconds without answers."""
    async def case(told):
        link = await Link("chat", lab.server_ports["vision"]).start()
        link.delay = 0.03
        child, socks = await lab.client(core, [link])
        reader, writer = await open_app(socks, lab.app_port)
        gap, broken, reopened = 0.0, None, 0
        start = last = time.monotonic()
        while time.monotonic() - start < wait and (broken is None or not gap):
            if broken is None and last - start > 3:
                broken = last
                if told:
                    lab.change_network(core, child, link)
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

    return await each([True, False], case)


async def scenario_dead(lab, core, wait):
    """The server's address swallows everything."""
    link = await Link("dead", lab.server_ports["vision"]).start()
    link.dead = True
    child, socks = await lab.client(core, [link])
    out = {**await get(lab, socks, 1000, wait), "net": seen(link)}
    lab.stop(child)
    return out


async def scenario_first_write(lab, core, wait):
    """The shared connection dies silently under a download, nobody is told; then a new request. Its
    first bytes are a real TLS ClientHello or an open GET: a client may send the first again by itself.
    `arrived` counts the requests the target got: 2 means that one was carried out twice."""
    folder = lab.folder
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(os.path.join(folder, "c.pem"), os.path.join(folder, "k.pem"))
    browser = ssl.create_default_context(cafile=os.path.join(folder, "c.pem"))

    async def once(kind, before, tls):
        arrived = 0

        async def count(reader, writer):
            """In front of the target: sees the first bytes as they came out of the proxy."""
            nonlocal arrived
            lines = []
            try:
                first = await reader.read(65536)
                if not first:
                    return
                arrived += 1
                back, onward = await asyncio.open_connection("127.0.0.1", inner)
                onward.write(first)

                async def carry(source, sink):
                    while data := await source.read(65536):
                        sink.write(data)
                        await sink.drain()
                    sink.close()

                lines = [asyncio.create_task(carry(reader, onward)), asyncio.create_task(carry(back, writer))]
                await asyncio.gather(*lines)
            except OSError:
                pass
            finally:
                for line in lines:
                    line.cancel()
                writer.close()

        site = await asyncio.start_server(target, "127.0.0.1", 0, ssl=server if tls else None)
        inner = site.sockets[0].getsockname()[1]
        outer = await asyncio.start_server(count, "127.0.0.1", 0)
        port = outer.sockets[0].getsockname()[1]
        link = await Link(kind, lab.server_ports[kind]).start()
        link.delay = 0.03
        child, socks = await lab.client(core, [link], kind)
        reader, held = await open_app(socks, lab.app_port)
        held.write(b"GET /drip HTTP/1.1\r\n\r\n")
        await reader.readexactly(1000)
        for _ in range(before - 1):
            assert (await get(lab, socks, 1000, wait))["ok"], "the network is still fine here"
        link.change_network()
        start, writer = time.monotonic(), None
        result = {"answer": None}

        async def ask():
            nonlocal writer
            answer, writer = await open_app(socks, port)
            if tls:
                await writer.start_tls(browser, server_hostname=NAME)
            writer.write(b"GET /1000 HTTP/1.1\r\nHost: t\r\n\r\n")
            await answer.readuntil(b"\r\n\r\n")
            await answer.readexactly(1000)
            result["answer"] = round(time.monotonic() - start, 2)

        try:
            await asyncio.wait_for(ask(), wait)
        except TimeoutError:
            result["end"] = "none"
        except (OSError, asyncio.IncompleteReadError) as error:
            result["end"] = f"{type(error).__name__} after {time.monotonic() - start:.2f} s"
        await asyncio.sleep(3)  # a second copy may come later than the answer
        result["arrived"] = arrived
        for each_writer in (held, writer):
            if each_writer:
                each_writer.close()
        lab.stop(child)
        site.close()
        outer.close()
        return result

    out = {}
    for _ in range(int(os.environ.get("REPEATS", "5"))):
        for kind in ("xhttp", "vision"):
            for before in (1, 3):
                for tls in (True, False):
                    name = f"{kind}/{before} before/{'ClientHello' if tls else 'GET'}"
                    out.setdefault(name, []).append(await once(kind, before, tls))
    return out


ALONE = ("clean", "media", "burst", "first_write")


async def each(cases, case):
    """Independent cases side by side, each with its own link and client process."""
    results = await asyncio.gather(*(case(*c) if isinstance(c, tuple) else case(c) for c in cases))
    return {(c[0] if isinstance(c, tuple) else c): r for c, r in zip(cases, results)}


HELLOS = ["chrome", "firefox", "safari", "qq", "edge", "ios", "random"]
KINDS = [("vision", False), ("plain", True), ("xhttp", False)]


async def main():
    core, names = sys.argv[1], sys.argv[2:]
    wait = float(os.environ.get("WAIT", "60"))
    table = {k.removeprefix("scenario_"): v for k, v in globals().items() if k.startswith("scenario_")}
    with tempfile.TemporaryDirectory() as folder:
        lab = Lab(folder)
        try:
            await lab.start()
            async def one(name):
                result = await table[name](lab, core, wait)
                print(json.dumps({"client": core, "scenario": name, "wait": wait, "result": result}), flush=True)

            wanted = names or list(table)
            for name in wanted:  # these measure speed and memory: nothing else runs meanwhile
                if name in ALONE:
                    await one(name)
            await asyncio.gather(*(one(name) for name in wanted if name not in ALONE))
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


asyncio.run(main())
