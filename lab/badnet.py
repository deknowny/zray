"""A bad network between a proxy client and its server, in one process on 127.0.0.1.

The client connects to a Link's port, the link forwards to the server. What a middlebox or a
phone does to the connection is a set of fields that may change while connections are open.
It sees a byte stream, not packets: segment-level tricks (MSS, TTL, splitting a hello) are
neither hurt nor rewarded here.
"""
import asyncio
import collections
import time


class Late:
    """A writer whose bytes arrive `delay` later, without slowing the flow."""

    def __init__(self, link, writer):
        self.link, self.writer = link, writer
        self.queue = asyncio.Queue(64)
        self.task = asyncio.create_task(self.run())

    async def put(self, data):
        await self.queue.put((time.monotonic() + self.link.delay, data))

    async def run(self):
        while True:
            at, data = await self.queue.get()
            wait = at - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            try:
                if data is None:
                    self.writer.write_eof()
                    return
                self.writer.write(data)
                await self.writer.drain()
            except OSError:
                return


class Link:
    def __init__(self, name, server_port):
        self.name = name
        self.server_port = server_port
        self.port = None
        self.dead = False            # accepts and never answers (a filtered address)
        self.cut_hello_over = 0      # ClientHello longer than this: the rest is lost, silence
        self.freeze_after = 0        # bytes from the server, then silence in both directions
        self.handshake_limit = 0     # more new handshakes than this at once: ban
        self.ban_seconds = 120.0
        self.delay = 0.0             # one-way, seconds
        self.epoch = 0               # connections of an older epoch are silent (network change)
        self.banned_until = 0.0
        self.shaking = set()
        self.events = collections.Counter()
        self.opened = []             # monotonic times of new connections
        self.peak_handshakes = 0
        self.writers = set()
        self.tasks = set()           # asyncio itself keeps only weak references

    async def start(self):
        server = await asyncio.start_server(self.serve, "127.0.0.1", 0, backlog=512)
        self.port = server.sockets[0].getsockname()[1]
        return self

    def change_network(self):
        """Every open connection goes silent without a FIN or RST; new ones work."""
        self.epoch += 1

    def cut_connections(self):
        """Every open connection is reset; new ones work."""
        for writer in list(self.writers):
            writer.transport.abort()

    async def serve(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        me, epoch = object(), self.epoch
        self.writers.add(writer)
        self.events["tcp"] += 1
        self.opened.append(time.monotonic())
        up_writer, lines = None, []
        state = {"silent": self.dead, "down": 0}

        def silent():
            return state["silent"] or epoch != self.epoch

        try:
            first = await reader.read(65536)
            if not first:
                return
            if len(first) >= 5 and first[0] == 0x16:
                size = 5 + int.from_bytes(first[3:5], "big")
                while len(first) < size:
                    more = await reader.read(65536)
                    if not more:
                        return
                    first += more
                self.events["hello"] += 1
                self.events[f"hello_bytes_{size}"] += 1
                if self.cut_hello_over and size > self.cut_hello_over:
                    self.events["hello_cut"] += 1
                    state["silent"] = True
                self.shaking.add(me)
                self.peak_handshakes = max(self.peak_handshakes, len(self.shaking))
                now = time.monotonic()
                if self.handshake_limit and len(self.shaking) > self.handshake_limit and now >= self.banned_until:
                    self.banned_until = now + self.ban_seconds
                    self.events["ban"] += 1
                if now < self.banned_until:
                    self.events["banned"] += 1
                    state["silent"] = True
            if silent():
                self.shaking.discard(me)
                while await reader.read(65536):
                    pass
                return
            up_reader, up_writer = await asyncio.open_connection("127.0.0.1", self.server_port)

            up_line, down_line = Late(self, up_writer), Late(self, writer)
            lines += [up_line.task, down_line.task]

            async def upward():
                data = first
                while data:
                    if not silent():
                        await up_line.put(data)
                    data = await reader.read(65536)
                    self.shaking.discard(me)  # the client's second flight ends the handshake
                if not silent():
                    await up_line.put(None)

            async def downward():
                while True:
                    data = await up_reader.read(65536)
                    if silent():
                        if not data:
                            return
                        continue
                    if not data:
                        await down_line.put(None)
                        return
                    if self.freeze_after and state["down"] + len(data) > self.freeze_after:
                        await down_line.put(data[: self.freeze_after - state["down"]])
                        state["silent"] = True
                        self.events["freeze"] += 1
                        continue
                    state["down"] += len(data)
                    await down_line.put(data)

            await asyncio.gather(upward(), downward())
            await asyncio.gather(*lines)
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            self.shaking.discard(me)
            self.writers.discard(writer)
            for line in lines:
                line.cancel()
            for each in (writer, up_writer):
                if each is not None:
                    each.close()
