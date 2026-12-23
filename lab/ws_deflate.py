"""zray against a WebSocket server of another make that compresses.

    python3 lab/ws_deflate.py target/release/zray

The server is Python's `websockets`; behind it stands a VLESS echo of a few lines. zray's frames have to
be readable for zlib, and what zlib packed for zray.
"""
import asyncio
import http
import os
import pathlib
import sys
import tempfile

from websockets.asyncio.server import serve
from websockets.extensions.permessage_deflate import ServerPerMessageDeflateFactory

USER = "5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a"
SIZE = 3_000_000
# How the server answers to the offer: its extension, whether it refuses the offer with status 400, and
# which of three connections must have offered (one more request follows a refusal).
MODES = {
    "agrees": (ServerPerMessageDeflateFactory(), False, [True] * 3),
    "starts anew with each message": (ServerPerMessageDeflateFactory(
        server_no_context_takeover=True, client_no_context_takeover=True), False, [True] * 3),
    "small windows": (ServerPerMessageDeflateFactory(
        server_max_window_bits=9, client_max_window_bits=9), False, [True] * 3),
    "does not compress": (None, False, [True] * 3),
    "refuses": (None, True, [True, False, False, False]),
}


async def echo(ws):
    data = b""
    while len(data) < 26:
        data += await ws.recv()
    # Version, user, no additions, TCP, port, IPv4.
    assert data[0] == 0 and data[17] == 0 and data[18] == 1 and data[21] == 1, data[:26].hex()
    await ws.send(b"\0\0" + data[26:])
    turn = 0
    async for data in ws:
        turn += 1
        # Every third answer is a message of several frames.
        third = len(data) // 3 + 1
        await ws.send([data[:third], data[third:]] if turn % 3 == 0 else data)


async def there_and_back(port, data):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"\x05\x01\x00")
    await reader.readexactly(2)
    writer.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x07")
    answer = await reader.readexactly(10)
    assert answer[1] == 0, f"SOCKS answer {answer[1]}"

    async def send():
        place, sizes = 0, [1, 2, 125, 126, 700, 16_370, 16_371, 100_000]
        while place < len(data):
            sizes.append(sizes.pop(0))
            writer.write(data[place:place + sizes[-1]])
            await writer.drain()
            place += sizes[-1]

    sending = asyncio.create_task(send())
    back = await reader.readexactly(len(data))
    await sending
    writer.close()
    assert back == data, "other bytes came back"


async def ready(port):
    for _ in range(100):
        try:
            _, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.close()
            return
        except OSError:
            await asyncio.sleep(0.05)
    raise RuntimeError("zray did not start")


async def check(zray, name, listen):
    extension, refuses, expected = MODES[name]
    offers, agreed = [], []

    def look(connection, request):
        offer = request.headers.get("Sec-WebSocket-Extensions")
        offers.append(offer is not None)
        if refuses and offer:
            return connection.respond(http.HTTPStatus.BAD_REQUEST, "no extensions\n")

    async def handle(ws):
        agreed.append(bool(ws.protocol.extensions))
        await echo(ws)

    extensions = [extension] if extension else None
    async with serve(handle, "127.0.0.1", 0, compression=None, extensions=extensions,
                     process_request=look, max_size=None) as server:
        port = server.sockets[0].getsockname()[1]
        with tempfile.TemporaryDirectory() as folder:
            links = pathlib.Path(folder) / "links.txt"
            links.write_text(f"vless://{USER}@127.0.0.1:{port}?encryption=none&security=none&type=ws&path=%2Fw#x\n")
            child = await asyncio.create_subprocess_exec(
                zray, "run", "-links", str(links), "-listen", f"127.0.0.1:{listen}")
            try:
                await ready(listen)
                text = b"".join(b"line %d of a text that can be compressed\n" % n for n in range(SIZE // 40))
                for data in (os.urandom(SIZE), text, os.urandom(5_000) * 200):
                    await asyncio.wait_for(there_and_back(listen, data), 60)
            finally:
                child.kill()
                await child.wait()
    assert offers == expected, f"offers: {offers}"
    assert agreed == [extension is not None] * 3, f"agreed: {agreed}"
    print("ok  ", name, flush=True)


async def main():
    for number, name in enumerate(MODES):
        await check(sys.argv[1], name, 21_080 + number)


asyncio.run(main())
