#!/usr/bin/env python3
"""Records the first QUIC flight of the installed Chrome and prints it decoded (RFC 9000, 9001).

A fresh profile opens a made-up name that resolves to a local socket which never answers.
Nothing leaves the machine. Usage: python3 -I chrome_initial.py [runs] [out.json]
Needs: Google Chrome, the openssl command (AES).
"""
import hashlib
import hmac
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")  # RFC 9001, 5.2


def expand(secret, label, length):
    label = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(label)]) + label + b"\0"
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()[:length]


def aes(mode, key, data, iv=None):
    command = ["openssl", "enc", f"-aes-128-{mode}", "-nopad", "-K", key.hex()]
    if iv:
        command += ["-iv", iv.hex()]
    return subprocess.run(command, input=data, capture_output=True, check=True).stdout


def varint(data, at):
    length = 1 << (data[at] >> 6)
    value = int.from_bytes(data[at:at + length], "big") & ((1 << (8 * length - 2)) - 1)
    return value, at + length


def packets(datagram):
    """Client Initial packets of a datagram, decrypted (tags are not checked)."""
    at = 0
    while at < len(datagram) and datagram[at] & 0xf0 == 0xc0:
        start = at
        version = datagram[at + 1:at + 5].hex()
        at += 5
        dcid = datagram[at + 1:at + 1 + datagram[at]]
        at += 1 + len(dcid)
        scid = datagram[at + 1:at + 1 + datagram[at]]
        at += 1 + len(scid)
        token, at = varint(datagram, at)
        at += token
        length, at = varint(datagram, at)
        initial = hmac.new(SALT, dcid, hashlib.sha256).digest()
        secret = expand(initial, b"client in", 32)
        key, iv, hp = (expand(secret, name, size) for name, size in
                       ((b"quic key", 16), (b"quic iv", 12), (b"quic hp", 16)))
        mask = aes("ecb", hp, datagram[at + 4:at + 20])
        first = datagram[start] ^ mask[0] & 0x0f
        size = (first & 3) + 1
        number = bytes(a ^ b for a, b in zip(datagram[at:at + size], mask[1:]))
        nonce = bytes(a ^ b for a, b in zip(iv, number.rjust(12, b"\0")))
        body = aes("ctr", key, datagram[at + size:at + length - 16], nonce + b"\0\0\0\x02")
        yield {"version": version, "dcid": dcid.hex(), "scid": scid.hex(), "token": token,
               "number": number.hex(), "size": at + length - start, "frames": list(frames(body))}
        at += length


def frames(body):
    at = 0
    while at < len(body):
        kind = body[at]
        start = at
        if kind == 0:
            while at < len(body) and body[at] == 0:
                at += 1
            yield ["PADDING", at - start]
        elif kind == 1:
            at += 1
            yield ["PING"]
        elif kind == 6:
            offset, at = varint(body, at + 1)
            length, at = varint(body, at)
            yield ["CRYPTO", offset, length, body[at:at + length].hex()]
            at += length
        else:
            yield ["OTHER", body[at:].hex()]
            return


def transport_parameters(data):
    at = 0
    while at < len(data):
        key, at = varint(data, at)
        length, at = varint(data, at)
        yield [hex(key), data[at:at + length].hex()]
        at += length


def hello(data):
    at = 4 + 2 + 32
    session, at = data[at], at + 1
    at += session
    size = int.from_bytes(data[at:at + 2], "big")
    suites = data[at + 2:at + 2 + size].hex(" ", 2)
    at += 2 + size + 1 + data[at + 2 + size]
    at += 2
    extensions = []
    while at < len(data):
        kind = int.from_bytes(data[at:at + 2], "big")
        length = int.from_bytes(data[at + 2:at + 4], "big")
        body = data[at + 4:at + 4 + length]
        at += 4 + length
        value = list(transport_parameters(body)) if kind == 0x39 else body.hex()
        extensions.append([hex(kind), length, value])
    return {"length": len(data), "session_id": session, "suites": suites, "extensions": extensions}


def record():
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.bind(("127.0.0.1", 0))
    listener.settimeout(0.5)
    port = listener.getsockname()[1]
    profile = tempfile.mkdtemp(prefix="chrome-initial-")
    chrome = subprocess.Popen(
        [CHROME, "--headless=new", f"--user-data-dir={profile}", "--no-first-run",
         "--no-default-browser-check", "--disable-background-networking", "--disable-sync",
         "--origin-to-force-quic-on=example.test:443",
         f"--host-resolver-rules=MAP example.test 127.0.0.1:{port}, MAP * ~NOTFOUND",
         "https://example.test/"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    seen, begin, connection = [], None, None
    deadline = time.monotonic() + 8
    try:
        while time.monotonic() < deadline and (begin is None or time.monotonic() - begin < 1.5):
            try:
                datagram = listener.recv(4096)
            except socket.timeout:
                continue
            begin = begin or time.monotonic()
            decoded = list(packets(datagram))
            if not decoded:
                continue
            connection = connection or decoded[0]["dcid"]
            if decoded[0]["dcid"] == connection:
                seen.append({"ms": round(1000 * (time.monotonic() - begin)),
                             "size": len(datagram), "packets": decoded})
    finally:
        chrome.terminate()
        chrome.wait()
        listener.close()
        shutil.rmtree(profile, ignore_errors=True)
    crypto = {}
    for datagram in seen:
        for packet in datagram["packets"]:
            for frame in packet["frames"]:
                if frame[0] == "CRYPTO":
                    crypto[frame[1]] = bytes.fromhex(frame[3])
    data = b""
    for offset in sorted(crypto):
        if offset <= len(data):
            data = data[:offset] + crypto[offset] + data[offset + len(crypto[offset]):]
    return {"datagrams": seen, "hello": hello(data) if len(data) > 100 else None, "raw": data.hex()}


def main():
    runs = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    with ThreadPoolExecutor(3) as pool:
        records = list(pool.map(lambda _: record(), range(runs)))
    if len(sys.argv) > 2:
        with open(sys.argv[2], "w") as out:
            json.dump(records, out, indent=1)
    for item in records:
        print("=" * 60)
        for datagram in item["datagrams"]:
            for packet in datagram["packets"]:
                layout = [frame[:3] for frame in packet["frames"]]
                print(datagram["ms"], "ms", datagram["size"], "dcid", len(packet["dcid"]) // 2,
                      "scid", len(packet["scid"]) // 2, "pn", packet["number"], layout)
        if item["hello"]:
            print({key: value for key, value in item["hello"].items() if key != "extensions"})
            for kind, length, value in item["hello"]["extensions"]:
                print(" ", kind, length, value if len(str(value)) < 700 else str(value)[:120] + "…")


main()
