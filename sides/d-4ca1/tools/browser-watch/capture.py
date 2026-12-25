"""Local TLS capture of real browsers without pcap rights. Nothing leaves 127.0.0.1.
serve SECONDS OUTDIR : 9443 hello listener (saves the hello, closes);
                       9444 relay to an OpenSSL server that only knows P-384 (HelloRetryRequest);
                       9445 relay to an ordinary OpenSSL TLS 1.3 server (tickets, resumption);
                       9446 relay to a TLS 1.2 server.
Relays save the client's bytes (c2s-*.bin) and the record log (flow-*.jsonl)."""
import json, os, socket, subprocess, sys, threading, time

secs, out = int(sys.argv[1]), sys.argv[2]
os.makedirs(out, exist_ok=True)
import shutil
SSL = shutil.which("openssl")
key, crt = os.path.join(out, "k.pem"), os.path.join(out, "c.pem")
subprocess.run([SSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "30",
                "-subj", "/CN=example", "-addext", "subjectAltName=DNS:*.example,DNS:localhost", "-keyout", key, "-out", crt],
               check=True, capture_output=True)
counter, lock = [0], threading.Lock()


def number():
    with lock:
        counter[0] += 1
        return counter[0]


def records(buf):
    i = 0
    while len(buf) - i >= 5:
        n = int.from_bytes(buf[i + 3:i + 5], "big")
        if len(buf) - i < 5 + n:
            break
        yield buf[i:i + 5 + n]
        i += 5 + n


def hello(conn, tag):
    conn.settimeout(5)
    buf = b""
    try:
        while True:
            d = conn.recv(65536)
            if not d:
                break
            buf += d
            if any(True for _ in records(buf)):
                open(os.path.join(out, f"hello-{number()}.bin"), "wb").write(next(records(buf)))
                break
    except OSError:
        pass
    conn.close()


def relay(port, tag):
    def run(conn, _):
        n, start = number(), time.monotonic()
        up = socket.create_connection(("127.0.0.1", port))
        log = open(os.path.join(out, f"flow-{tag}-{n}.jsonl"), "w")
        def pump(a, b, d):
            buf, seen = b"", 0
            try:
                while True:
                    x = a.recv(65536)
                    if not x:
                        break
                    t = round((time.monotonic() - start) * 1000, 2)
                    buf += x
                    rs = list(records(buf))
                    for r in rs[seen:]:
                        log.write(json.dumps({"t": t, "dir": d, "type": r[0], "len": len(r) - 5}) + "\n")
                    seen = len(rs)
                    log.flush()
                    b.sendall(x)
            except OSError:
                pass
            if d == "c2s":
                open(os.path.join(out, f"c2s-{tag}-{n}.bin"), "wb").write(buf)
            try:
                b.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        t = threading.Thread(target=pump, args=(up, conn, "s2c"), daemon=True)
        t.start()
        pump(conn, up, "c2s")
        t.join(3)
        conn.close(); up.close()
    return run


GROUP = os.environ.get("COOKIE_GROUP", "0017")
HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def cookie(conn, _):
    """Answers with a hand-made HelloRetryRequest: P-256 and a 40-byte cookie; saves both hellos."""
    n, buf = number(), b""
    conn.settimeout(4)
    try:
        while not any(True for _ in records(buf)):
            buf += conn.recv(65536)
        sid = buf[44:76]
        e = bytes.fromhex("002b00020304" "00330002" + GROUP + "002c002a0028") + bytes(range(40))
        b = b"\x03\x03" + HRR + b"\x20" + sid + bytes.fromhex("130100") + len(e).to_bytes(2, "big") + e
        h = b"\x02" + len(b).to_bytes(3, "big") + b
        conn.sendall(b"\x16\x03\x03" + len(h).to_bytes(2, "big") + h + bytes.fromhex("140303000101"))
        while sum(1 for r in records(buf) if r[0] == 22) < 2:
            x = conn.recv(65536)
            if not x:
                break
            buf += x
    except OSError:
        pass
    open(os.path.join(out, f"c2s-cookie-{n}.bin"), "wb").write(buf)
    conn.close()


def listen(port, handler, tag):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handler, args=(c, tag), daemon=True).start()


def server(port, *extra):
    return subprocess.Popen([SSL, "s_server", "-accept", f"127.0.0.1:{port}", "-key", key, "-cert", crt, "-www", "-quiet", *extra],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=open(os.path.join(out, f"srv{port}.log"), "w"))


procs = [server(9548, "-tls1_3", "-no_ticket"), server(9544, "-groups", "P-384", "-tls1_3"), server(9545, "-tls1_3"), server(9546, "-tls1_2")]
for p, h, t in ((9443, hello, "h"), (9444, relay(9544, "hrr"), "hrr"), (9445, relay(9545, "tls13"), "tls13"), (9446, relay(9546, "tls12"), "tls12"), (9447, cookie, "cookie"), (9448, relay(9548, "short"), "short")):
    threading.Thread(target=listen, args=(p, h, t), daemon=True).start()
print("ready", flush=True)
time.sleep(secs)
for p in procs:
    p.kill()
