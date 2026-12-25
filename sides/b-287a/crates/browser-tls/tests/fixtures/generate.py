#!/usr/bin/env python3
"""Writes the synthetic ClientHello fixtures: android-webview/*.bin and telegram-android/*.bin.

  python3 -I generate.py          write the files
  python3 -I generate.py --check  exit 1 when a file differs from what this script writes

These files are not captures. The tables below list what is the same in every hello of the
client (cipher suites, extension bytes and lengths). Everything that belongs to one connection
(random, session ID, GREASE values, extension order, key shares, ECH payload, ticket, binder)
comes from a fixed-seed generator, and the server names are example names. The script shares no
code with the Rust hello builder, so the tests compare two independent descriptions.
"""
import pathlib
import random
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
SUITES = bytes.fromhex("130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035")
WEBVIEW_SIGALGS = bytes.fromhex("09040905090604030804040105030805050108060601")
SHORT_SIGALGS = bytes.fromhex("001004030804040105030805050108060601")
ALPN = bytes.fromhex("000c02683208687474702f312e31")
H2_SETTINGS = bytes.fromhex("0003026832")


def u16(value):
    return struct.pack(">H", value)


def grease(rng):
    return bytes([rng.randrange(16) * 16 + 10]) * 2


def grease_pair(rng):
    first = grease(rng)
    second = grease(rng)
    while second == first:
        second = grease(rng)
    return first, second


def server_name(name):
    raw = name.encode()
    return u16(len(raw) + 3) + b"\0" + u16(len(raw)) + raw


def key_shares(rng, group, sizes):
    body = group + u16(1) + b"\0"
    for code, size in sizes:
        body += u16(code) + u16(size) + rng.randbytes(size)
    return u16(len(body)) + body


def record(rng, extensions):
    encoded = b"".join(kind + u16(len(data)) + data for kind, data in extensions)
    suites = grease(rng) + SUITES
    body = b"\x03\x03" + rng.randbytes(32) + b"\x20" + rng.randbytes(32)
    body += u16(len(suites)) + suites + b"\x01\0" + u16(len(encoded)) + encoded
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + u16(len(handshake)) + handshake


def webview(seed, name, ech_payload=None, ticket=None):
    rng = random.Random(seed)
    group, version, sigalg = grease(rng), grease(rng), grease(rng)
    first, last = grease_pair(rng)
    middle = [
        (u16(0x0000), server_name(name)),
        (u16(0x0017), b""),
        (u16(0xFF01), b"\0"),
        (u16(0x000A), u16(10) + group + bytes.fromhex("11ec001d00170018")),
        (u16(0x000B), b"\x01\0"),
        (u16(0x0023), b""),
        (u16(0x0010), ALPN),
        (u16(0x0005), b"\x01\0\0\0\0"),
        (u16(0x000D), u16(24) + sigalg + WEBVIEW_SIGALGS),
        (u16(0x0012), b""),
        (u16(0x0033), key_shares(rng, group, [(0x11EC, 1216), (0x001D, 32)])),
        (u16(0x002D), b"\x01\x01"),
        (u16(0x002B), b"\x06" + version + bytes.fromhex("03040303")),
        (u16(0x001B), b"\x02\0\x02"),
        (u16(0x44CD), H2_SETTINGS),
    ]
    if ech_payload:
        ech = bytes.fromhex("0000010001") + rng.randbytes(1) + u16(32) + rng.randbytes(32)
        middle.append((u16(0xFE0D), ech + u16(ech_payload) + rng.randbytes(ech_payload)))
    rng.shuffle(middle)
    extensions = [(first, b""), *middle, (last, b"\0")]
    if ticket:
        identity = u16(ticket) + rng.randbytes(ticket) + rng.randbytes(4)
        binder = b"\x20" + rng.randbytes(32)
        extensions.append((u16(0x0029), u16(len(identity)) + identity + u16(33) + binder))
    return record(rng, extensions)


def telegram_android(seed, name):
    rng = random.Random(seed)
    group, version = grease(rng), grease(rng)
    first, last = grease_pair(rng)
    extensions = [
        (first, b""),
        (u16(0x0000), server_name(name)),
        (u16(0x0017), b""),
        (u16(0xFF01), b"\0"),
        (u16(0x000A), u16(8) + group + bytes.fromhex("001d00170018")),
        (u16(0x000B), b"\x01\0"),
        (u16(0x0023), b""),
        (u16(0x0010), ALPN),
        (u16(0x0005), b"\x01\0\0\0\0"),
        (u16(0x000D), SHORT_SIGALGS),
        (u16(0x0012), b""),
        (u16(0x0033), key_shares(rng, group, [(0x001D, 32)])),
        (u16(0x002D), b"\x01\x01"),
        (u16(0x002B), b"\x0a" + version + bytes.fromhex("0304030303020301")),
        (u16(0x001B), b"\x02\0\x02"),
        (u16(0x4469), H2_SETTINGS),
        (last, b"\0"),
    ]
    # RFC 7685 padding up to a 512-byte handshake message. The fixed part of a hello is
    # 4 (header) + 2 + 32 + 33 + 2 + 32 + 2 + 2 bytes; the padding extension adds 4 of its own.
    used = 109 + sum(4 + len(data) for _, data in extensions)
    extensions.append((u16(0x0015), bytes(512 - used - 4)))
    return record(rng, extensions)


def files():
    name = "relay.example.com"
    out = {}
    for index, payload in enumerate((144, 176, 208, 240, 144)):
        out[f"android-webview/hello-{index + 1}.bin"] = webview(100 + index, name, ech_payload=payload)
    for index in range(2):
        out[f"android-webview/resumed-{index + 1}.bin"] = webview(200 + index, name, ticket=105)
    out["telegram-android/hello-1.bin"] = telegram_android(300, "edge.example.com")
    return out


def main():
    stale = []
    for path, data in files().items():
        target = HERE / path
        if "--check" in sys.argv[1:]:
            if not target.exists() or target.read_bytes() != data:
                stale.append(path)
            continue
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(data)
    if stale:
        sys.exit("differs from generate.py: " + ", ".join(stale))


if __name__ == "__main__":
    main()
