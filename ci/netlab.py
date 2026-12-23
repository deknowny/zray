#!/usr/bin/env python3
"""White lists and bad networks made by the Linux kernel, with no access to the internet.

    sudo python3 ci/netlab.py --zray target/release/zray --xray .tools/xray [--only NAME]

Three network namespaces: phone -- operator -- world. zray runs as a client in `phone`, the reference
server (Xray, REALITY) in `world`. `operator` only forwards packets; nftables, iptables' string match
and netem make it filter, cut and slow them. Addresses are from the documentation ranges.

Every case runs the steps of a messenger: open a connection and exchange a small message, load a
list, send a photo, load a video, echo call packets over UDP. A case states which steps must work.
A step that must not work has to end with an error or a close in time, not hang: a hang is reported
as `stuck`, and fails the run unless the case says `may_hang`.
"""
import argparse, contextlib, hashlib, json, os, pathlib, signal, socket, struct, subprocess, sys, tempfile, threading, time

LISTED, OTHER = "198.51.100.10", "203.0.113.20"     # two addresses of the same server
PHONE, PHONE2, OPERATOR_IN, OPERATOR_OUT = "192.0.2.2", "192.0.2.3", "192.0.2.1", "198.51.100.1"
SITE = "listed.example.com"
UUID = "00112233-4455-6677-8899-aabbccddeeff"
SHORT_ID = "5eed0f1a2b3c4d6e"
LIMIT = 25  # seconds for one step

STEPS = ("message", "list", "photo", "video", "call")
SMALL, LIST, PHOTO, VIDEO = 200, 60_000, 400_000, 2_000_000

# server: address the client dials; nft: rules of the operator's forward chain; name_list: drop TLS
# hellos without the listed name; netem: qdisc arguments, both directions; fails: steps that cannot work;
# either: steps that are printed but not judged. The limit of 16 KB counts what the server sends: for
# a photo, which goes up, that is the handshake and the ACKs, and how many of those there are varies.
# A call lasts 2 s and its packets are waited for 4 s: at 200 kbit it shares the queue with a video,
# and in the outage half of it falls into the 4 s without a network.
CASES = {
    "open": {},
    "ip-list, server listed": {"nft": [f"ip daddr {OTHER} drop"]},
    "ip-list, server not listed": {"server": OTHER, "nft": [f"ip daddr {OTHER} drop"], "fails": STEPS},
    "name-list, name listed": {"name_list": SITE},
    "name-list, name not listed": {"name_list": "another.example.com", "fails": STEPS},
    "udp closed": {"nft": ["meta l4proto udp drop"]},
    "only port 443": {"nft": ["tcp dport != 443 ct direction original drop", "meta l4proto udp drop"]},
    "silence after 16 KB": {"nft": ["tcp sport 443 ct reply bytes > 16384 drop"], "fails": ("list", "video", "call"),
                            "either": ("photo",), "may_hang": True},
    "mobile, 80 ms": {"netem": "delay 80ms 15ms distribution normal rate 8mbit limit 2000"},
    "loss 3 %": {"netem": "delay 40ms loss 3% rate 8mbit limit 2000"},
    "edge, 200 kbit": {"netem": "delay 250ms rate 200kbit limit 200", "sizes": 0.05, "either": ("call",)},
    "outage for 4 s": {"netem": "delay 40ms rate 8mbit limit 2000", "outage": (1.0, 4.0),
                       "either": ("call",)},
}


def run(*args, stdin=None, check=True):
    done = subprocess.run(args, input=stdin, text=True, capture_output=True, check=False)
    if check and done.returncode:
        raise SystemExit(f"{' '.join(args)}: {done.stderr.strip()}")
    return done.stdout


def ns(name, *args, **kw):
    return run("ip", "netns", "exec", f"zray-{name}", *args, **kw)


def inside(name):
    """Moves this thread into a namespace: sockets it opens belong there."""
    with open(f"/run/netns/zray-{name}", "rb") as handle:
        os.setns(handle.fileno(), os.CLONE_NEWNET)


def network_down():
    for name in ("phone", "operator", "world"):
        run("ip", "netns", "del", f"zray-{name}", check=False)


def network_up():
    network_down()
    for name in ("phone", "operator", "world"):
        run("ip", "netns", "add", f"zray-{name}")
        ns(name, "ip", "link", "set", "lo", "up")
    for left, right in (("phone", "operator"), ("world", "operator")):
        run("ip", "link", "add", f"z-{left}", "type", "veth", "peer", "name", f"z-{left}-op")
        run("ip", "link", "set", f"z-{left}", "netns", f"zray-{left}")
        run("ip", "link", "set", f"z-{left}-op", "netns", f"zray-{right}")
        ns(left, "ip", "link", "set", f"z-{left}", "up")
        ns(right, "ip", "link", "set", f"z-{left}-op", "up")
        # Real packets on the wire, not 64 KB segments that a filter would see whole.
        for where, device in ((left, f"z-{left}"), (right, f"z-{left}-op")):
            ns(where, "ethtool", "-K", device, "tso", "off", "gso", "off", "gro", "off", check=False)
    for address in (PHONE, PHONE2):
        ns("phone", "ip", "addr", "add", f"{address}/24", "dev", "z-phone")
    ns("operator", "ip", "addr", "add", f"{OPERATOR_IN}/24", "dev", "z-phone-op")
    ns("operator", "ip", "addr", "add", f"{OPERATOR_OUT}/24", "dev", "z-world-op")
    ns("operator", "ip", "route", "add", f"{OTHER}/32", "dev", "z-world-op")
    ns("world", "ip", "addr", "add", f"{LISTED}/24", "dev", "z-world")
    ns("world", "ip", "addr", "add", f"{OTHER}/32", "dev", "z-world")
    ns("phone", "ip", "route", "add", "default", "via", OPERATOR_IN)
    ns("world", "ip", "route", "add", "default", "via", OPERATOR_OUT)
    ns("operator", "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.netfilter.nf_conntrack_acct=1")


def operator(case):
    """Installs the rules of one case, replacing those of the previous one."""
    rules = "\n".join(f"    {rule}" for rule in case.get("nft", []))
    ns("operator", "nft", "-f", "-", stdin=f"""
table inet operator
delete table inet operator
table inet operator {{
  chain forward {{
    type filter hook forward priority 0; policy accept;
    ct state invalid drop
{rules}
  }}
}}
""")
    ns("operator", "iptables", "-F", "FORWARD")
    # The string match looks at one packet, so with a name list the whole hello must fit into one.
    mtu = "4000" if "name_list" in case else "1500"
    for where, device in (("phone", "z-phone"), ("operator", "z-phone-op"), ("operator", "z-world-op"), ("world", "z-world")):
        ns(where, "ip", "link", "set", device, "mtu", mtu)
    if "name_list" in case:
        # A flow whose first packets carry the listed name stays open (mark 1); in any other flow
        # the server's packets with data are lost.
        hello = ["-p", "tcp", "--dport", "443", "-m", "connbytes", "--connbytes", "0:6",
                 "--connbytes-dir", "original", "--connbytes-mode", "packets"]
        ns("operator", "iptables", "-A", "FORWARD", "-m", "connmark", "--mark", "1", "-j", "ACCEPT")
        ns("operator", "iptables", "-A", "FORWARD", *hello, "-m", "string", "--algo", "bm",
           "--string", case["name_list"], "-j", "CONNMARK", "--set-mark", "1")
        ns("operator", "iptables", "-A", "FORWARD", "-m", "connmark", "--mark", "1", "-j", "ACCEPT")
        ns("operator", "iptables", "-A", "FORWARD", "-p", "tcp", "--sport", "443", "-m", "length",
           "--length", "100:65535", "-j", "DROP")
    set_netem(case.get("netem"))


def set_netem(spec):
    for device in ("z-phone-op", "z-world-op"):
        ns("operator", "tc", "qdisc", "del", "dev", device, "root", check=False)
        if spec:
            ns("operator", "tc", "qdisc", "add", "dev", device, "root", "netem", *spec.split())


# ---- servers in `world`

def pattern(size):
    block = hashlib.sha256(b"zray netlab").digest() * 2048
    return (block * (size // len(block) + 1))[:size]


def exactly(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(min(65536, size - len(data)))
        if not part:
            raise ConnectionError(f"closed after {len(data)} of {size} bytes")
        data += part
    return bytes(data)


def serve_tcp():
    """Request: upload size, download size (4 bytes each), then the upload."""
    inside("world")
    server = socket.create_server(("0.0.0.0", 9000), backlog=64)

    def one(sock):
        with contextlib.suppress(OSError), sock:
            while True:
                up, down = struct.unpack(">II", exactly(sock, 8))
                if exactly(sock, up) != pattern(up):
                    return
                sock.sendall(pattern(down))

    while True:
        threading.Thread(target=one, args=(server.accept()[0],), daemon=True).start()


def serve_udp():
    inside("world")
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("0.0.0.0", 9001))
    while True:
        data, peer = server.recvfrom(65536)
        server.sendto(data, peer)


# ---- the application in `phone`

def socks(command, port, timeout):
    sock = socket.create_connection(("127.0.0.1", 1080), timeout=timeout)
    sock.sendall(b"\x05\x01\x00")
    exactly(sock, 2)
    sock.sendall(struct.pack(">BBBB4sH", 5, command, 0, 1, socket.inet_aton(LISTED if command == 1 else "0.0.0.0"), port))
    reply = exactly(sock, 10)
    if reply[1]:
        raise ConnectionError(f"SOCKS status {reply[1]}")
    return sock, struct.unpack(">H", reply[8:])[0]


def exchange(up, down):
    with socks(1, 9000, LIMIT)[0] as sock:
        sender = threading.Thread(target=lambda: sock.sendall(struct.pack(">II", up, down) + pattern(up)), daemon=True)
        sender.start()
        if exactly(sock, down) != pattern(down):
            raise ConnectionError("wrong bytes")


def call():
    """Two seconds of a call: 100 packets, at least 80 % must come back."""
    control, port = socks(3, 0, LIMIT)
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        head = struct.pack(">HBB4sH", 0, 0, 1, socket.inet_aton(LISTED), 9001)
        back = set()

        def listen():
            with contextlib.suppress(OSError):
                while len(back) < 100:
                    data = sock.recv(2048)
                    back.add(struct.unpack(">I", data[10:14])[0])

        sock.bind(("127.0.0.1", 0))
        listener = threading.Thread(target=listen, daemon=True)
        listener.start()
        for number in range(100):
            sock.sendto(head + struct.pack(">I", number) + pattern(160), ("127.0.0.1", port))
            time.sleep(0.02)
        listener.join(6)
        if len(back) < 80:
            raise ConnectionError(f"{len(back)} of 100 packets came back")


def step(name, scale):
    actions = {
        "message": lambda: exchange(SMALL, SMALL),
        "list": lambda: exchange(SMALL, int(LIST * scale)),
        "photo": lambda: exchange(int(PHOTO * scale), SMALL),
        "video": lambda: exchange(SMALL, int(VIDEO * scale)),
        "call": call,
    }
    result = {}

    def work():
        inside("phone")
        started = time.monotonic()
        try:
            actions[name]()
            result["state"] = "ok"
        except TimeoutError:
            result["state"] = "stuck"
        except (OSError, struct.error) as error:
            result["state"], result["why"] = "error", str(error)
        result["seconds"] = round(time.monotonic() - started, 2)

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(LIMIT + 10)
    return result or {"state": "stuck", "seconds": LIMIT + 10}


# ---- programs under test

def reality_keys(xray):
    lines = dict(line.split(":", 1) for line in run(xray, "x25519").splitlines() if ":" in line)
    values = {key.strip().lower(): value.strip() for key, value in lines.items()}
    private = next(value for key, value in values.items() if "private" in key)
    public = next(value for key, value in values.items() if "public" in key or "password" in key)
    return private, public


def server_config(private):
    return {"log": {"loglevel": "warning"}, "inbounds": [{
        "listen": "0.0.0.0", "port": 443, "protocol": "vless",
        "settings": {"clients": [{"id": UUID, "flow": "xtls-rprx-vision"}], "decryption": "none"},
        "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
            "dest": "127.0.0.1:8443", "serverNames": [SITE], "privateKey": private, "shortIds": [SHORT_ID]}},
    # The site under test has a private address, which Xray's freedom blocks by default.
    }], "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}


def client_link(server, public):
    return (f"vless://{UUID}@{server}:443?type=tcp&flow=xtls-rprx-vision&security=reality&sni={SITE}"
            f"&pbk={public}&sid={SHORT_ID}&fp=chrome#netlab\n")


@contextlib.contextmanager
def program(where, name, args, folder, ready):
    log = open(folder / f"{name}.log", "ab")
    process = subprocess.Popen(["ip", "netns", "exec", f"zray-{where}", *args], stdout=log, stderr=log,
                               stdin=subprocess.DEVNULL, start_new_session=True)
    try:
        for _ in range(100):
            if process.poll() is not None:
                raise SystemExit(f"{name} exited: {(folder / f'{name}.log').read_text(errors='replace')[-2000:]}")
            if f":{ready} " in ns(where, "ss", "-Hltn"):
                break
            time.sleep(0.1)
        else:
            raise SystemExit(f"{name} does not listen on {ready}")
        yield process
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGTERM)
        process.wait(10)
        log.close()


def warm_up(zray, links, folder):
    """A fresh Xray studies the site it hides behind for some seconds and keeps clients waiting."""
    operator({})
    for _ in range(4):
        with program("phone", "zray", [zray, "run", "-links", str(links)], folder, 1080):
            if step("message", 1)["state"] == "ok":
                return
    raise SystemExit("the server does not answer on an open network")


def outage(spec):
    after, length = spec["outage"]
    time.sleep(after)
    set_netem(spec["netem"] + " loss 100%")
    time.sleep(length)
    set_netem(spec["netem"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--zray", required=True, type=os.path.abspath)
    parser.add_argument("--xray", required=True, type=os.path.abspath)
    parser.add_argument("--only")
    options = parser.parse_args()
    folder = pathlib.Path(tempfile.mkdtemp(prefix="zray-netlab-"))
    private, public = reality_keys(options.xray)
    (folder / "server.json").write_text(json.dumps(server_config(private)))
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
        "-subj", f"/CN={SITE}", "-addext", f"subjectAltName=DNS:{SITE}",
        "-keyout", str(folder / "site.key"), "-out", str(folder / "site.crt"))
    network_up()
    wrong, summary = [], []
    try:
        for server in (serve_tcp, serve_udp):
            threading.Thread(target=server, daemon=True).start()
        site = ["openssl", "s_server", "-accept", "8443", "-tls1_3", "-alpn", "h2,http/1.1", "-quiet", "-www",
                "-cert", str(folder / "site.crt"), "-key", str(folder / "site.key")]
        with program("world", "site", site, folder, 8443), \
             program("world", "xray", [options.xray, "run", "-c", str(folder / "server.json")], folder, 443):
            links = folder / "links.txt"
            links.write_text(client_link(LISTED, public))
            warm_up(options.zray, links, folder)
            for name, case in CASES.items():
                if options.only and options.only not in name:
                    continue
                operator(case)
                links.write_text(client_link(case.get("server", LISTED), public))
                with program("phone", "zray", [options.zray, "run", "-links", str(links)], folder, 1080):
                    # Steps are independent: run them together, as a messenger does.
                    results = {}
                    workers = [threading.Thread(target=lambda s=s: results.update({s: step(s, case.get("sizes", 1))}))
                               for s in STEPS]
                    if "outage" in case:
                        workers.append(threading.Thread(target=outage, args=(case,)))
                    for worker in workers:
                        worker.start()
                    for worker in workers:
                        worker.join()
                for s in STEPS:
                    result, must_fail = results[s], s in case.get("fails", ())
                    good = (result["state"] == "error" or (result["state"] == "stuck" and case.get("may_hang"))
                            ) if must_fail else result["state"] == "ok"
                    mark = "ok  " if good else "note" if s in case.get("either", ()) else "FAIL"
                    line = f"{mark} {name:28} {s:8} {result['state']:6} {result['seconds']:6} s {result.get('why', '')}"
                    print(line, flush=True)
                    summary.append(line)
                    if mark == "FAIL":
                        wrong.append(line)
        if wrong:
            for name in ("zray", "xray"):
                print(f"---- {name}\n{(folder / f'{name}.log').read_text(errors='replace')[-4000:]}")
    finally:
        network_down()
        if "GITHUB_STEP_SUMMARY" in os.environ:
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
                out.write("```\n" + "\n".join(summary) + "\n```\n")
    if wrong:
        sys.exit(f"{len(wrong)} steps differ from what the case expects")


if __name__ == "__main__":
    main()
