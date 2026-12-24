"""Every server a link may lead to, every kind of link, the same steps; a reference client next to us.

    python3 -I lab/compat.py [--server TEXT]... [--link TEXT]... [--local xray=/path] [--report FILE]

ZRAY and XRAY name the two clients. Clients and servers are black boxes: SOCKS5 in, the link out.
Releases are downloaded into --cache and checked against lab/servers.json; `--local ID=PATH` runs a
program at hand instead. The exit code is 1 when zray fails where the reference works. What the reference
did is printed only with --reference: public logs, summaries and artifacts carry our side alone.
"""
import argparse
import asyncio
import base64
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
import urllib.parse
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
BIG, SMALL = 3 * 1024 * 1024, 300_000  # `tcp` of a full row and of a fingerprint alone
WAIT = 20  # seconds one step may take
# `beside`: bytes of the download, short connections at a time, new clients one after another. It is nearly blind
# without an MTU of 1500 on the loopback: an earlier version of this client broke on a response ended twice, 43
# times of 75 with it and 3 of 75 with 65536. The other steps keep 65536: some servers drop UDP of 7000 bytes that does not fit.
LONG, BURST, ROUNDS = 21_000_000, 8, 15
STEPS = ("tcp", "half-close", "udp", "idle", "beside", "restart", "wrong user", "wrong key")
# Kind of listener, fingerprint, and whether all steps run (otherwise only `tcp`). `-pq`: the
# borrowed site prefers X25519MLKEM768; servers older than that group fail with such a site.
LINKS = [("vision", "chrome", True), ("plain", "chrome", True)] + [
    ("vision", fp, False) for fp in ("firefox", "safari", "android", "edge", "qq", "random")] + [
    ("vision-pq", fp, False) for fp in ("chrome", "firefox", "safari", "edge", "qq")]
METHODS = {"ss-aes128": "aes-128-gcm", "ss-aes256": "aes-256-gcm", "ss-chacha": "chacha20-ietf-poly1305",
           "ss-2022": "2022-blake3-aes-128-gcm"}
# A process per group, so that a server without one kind still shows the others.
GROUPS = {
    "reality": LINKS,
    "tls": [("vless-tls-vision", "chrome", True), ("trojan", "chrome", True)],
    "vmess": [("vmess", "chrome", True)],
    "ss": [("ss-aes128", "", False), ("ss-aes256", "", True), ("ss-chacha", "", True)],
    "ss-2022": [("ss-2022", "", True)],
    "streams": [(kind, "chrome", True) for kind in ("ws-tls", "grpc-tls", "upgrade-tls", "grpc-reality", "vmess-ws")],
    "xhttp": [("xhttp-tls", "chrome", True), ("xhttp-reality", "chrome", True)],
    # Over UDP; the reference client here is sing-box.
    "hy2": [("hy2", "", True)],
    "hy2-obfs": [("hy2-obfs", "", True)],
}
MASK = "salamander-test"  # the obfuscation password of `hy2-obfs`
# The first word of a kind (VMess: the second) is its transport: what an Xray configuration and a link call it.
TRANSPORTS = {
    "ws": ("ws", "wsSettings", {"path": "/w"}, {"type": "ws", "path": "/w"}),
    "grpc": ("grpc", "grpcSettings", {"serviceName": "name"}, {"type": "grpc", "serviceName": "name"}),
    "upgrade": ("httpupgrade", "httpupgradeSettings", {"path": "/u"}, {"type": "httpupgrade", "path": "/u"}),
    "xhttp": ("xhttp", "xhttpSettings", {"path": "/x"}, {"type": "xhttp", "path": "/x", "mode": "auto"}),
}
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


def install(servers):
    """Packages of the system, all at once: the mirrors can be slow."""
    names = sorted({x["apt"] for x in servers if "apt" in x and not shutil.which(x["family"])})
    if not names or "GITHUB_ACTIONS" not in os.environ:
        return
    for _ in range(2):
        try:
            done = subprocess.run(["sudo", "-n", "apt-get", "install", "-yq", "--no-install-recommends", *names],
                                  capture_output=True, text=True, timeout=240)
            if not done.returncode:
                return
            print(done.stderr[-500:])
        except subprocess.TimeoutExpired:
            print(f"apt-get: no end in 240 s, {' '.join(names)}")


def fetch(server, cache):
    """The program of a release, checked against its sum, or a package of the system."""
    if "apt" in server:
        return shutil.which(server["family"])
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
    if server["sha256"] is None:
        print(f"{server['id']}: not run until its SHA-256 is written down: {actual}")
        return None
    if actual != server["sha256"]:
        raise SystemExit(f"{server['id']}: SHA-256 is {actual}, expected {server['sha256']}")
    url, family = server["url"], server["family"]
    if url.endswith(".zip"):
        archive = zipfile.ZipFile(io.BytesIO(data))
        data = archive.read(next(x for x in archive.namelist() if x.rsplit("/", 1)[-1] == family))
    elif ".tar." in url:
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


def is_hy2(kind):
    return kind.startswith("hy2")


def is_vision(kind):
    return "vision" in kind


def is_tls(kind):
    return "tls" in kind or kind == "trojan"


def transport(kind):
    """The entry of TRANSPORTS, or None for plain TCP."""
    return TRANSPORTS.get(kind.removeprefix("vmess-").split("-")[0])


def xray_stream(kind):
    if not (found := transport(kind)):
        return {"network": "tcp"}
    network, name, settings, _ = found
    return {"network": network, name: settings}


# Server configurations: `ports` maps a kind of listener to its port.

def xray_server(ports, stand):
    def inbound(kind, port):
        out = {"listen": "127.0.0.1", "port": port}
        if kind in METHODS:
            return out | {"protocol": "shadowsocks", "settings": {
                "method": METHODS[kind], "password": password(kind), "network": "tcp,udp"}}
        stream = xray_stream(kind)
        if "vmess" in kind:
            return out | {"protocol": "vmess", "settings": {"clients": [{"id": USER}]}, "streamSettings": stream}
        tls = stream | {"security": "tls", "tlsSettings": {
            "certificates": [{"certificateFile": stand.cert, "keyFile": stand.key}]}}
        if kind == "trojan":
            return out | {"protocol": "trojan", "settings": {"clients": [{"password": USER}]}, "streamSettings": tls}
        user = {"id": USER} | ({"flow": FLOW} if is_vision(kind) else {})
        reality = stream | {"security": "reality", "realitySettings": {
            "dest": f"127.0.0.1:{stand.site(kind)}", "serverNames": [NAME], "privateKey": PRIVATE,
            "shortIds": [SHORT_ID]}}
        return out | {"protocol": "vless", "settings": {"clients": [user], "decryption": "none"},
                      "streamSettings": tls if "tls" in kind else reality}
    return {"log": {"loglevel": "info"}, "inbounds": [inbound(*item) for item in ports.items()],
            # Newer versions keep clients away from the server's own network without the rule.
            "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}


def sing_box_mask(kind):
    return {"obfs": {"type": "salamander", "password": MASK}} if kind == "hy2-obfs" else {}


def sing_box_client(kind, port, listen, stand, user=USER):
    """The reference for Hysteria2."""
    return {"log": {"level": "info"},
            "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": listen}],
            "outbounds": [{"type": "hysteria2", "server": "127.0.0.1", "server_port": port, "password": user,
                           "tls": {"enabled": True, "server_name": NAME, "alpn": ["h3"],
                                   "certificate_path": stand.cert}} | sing_box_mask(kind)]}


def hysteria_server(ports, stand):
    (kind, port), = ports.items()
    mask = {"obfs": {"type": "salamander", "salamander": {"password": MASK}}} if kind == "hy2-obfs" else {}
    return {"listen": f"127.0.0.1:{port}", "tls": {"cert": stand.cert, "key": stand.key},
            "auth": {"type": "password", "password": USER}} | mask


def sing_box_server(ports, stand):
    def inbound(kind, port):
        out = {"tag": kind, "listen": "127.0.0.1", "listen_port": port}
        if kind in METHODS:
            return out | {"type": "shadowsocks", "method": METHODS[kind], "password": password(kind)}
        if is_hy2(kind):
            return out | {"type": "hysteria2", "users": [{"password": USER}], "tls": {
                "enabled": True, "alpn": ["h3"], "certificate_path": stand.cert, "key_path": stand.key}} | sing_box_mask(kind)
        if kind == "tuic":
            return out | {"type": "tuic", "users": [{"uuid": USER, "password": USER}], "congestion_control": "bbr", "tls": {
                "enabled": True, "alpn": ["h3"], "certificate_path": stand.cert, "key_path": stand.key}}
        if found := transport(kind):
            name, _, settings, _ = found
            out["transport"] = {"type": name} | ({"service_name": "name"} if name == "grpc" else settings)
        if "vmess" in kind:
            return out | {"type": "vmess", "users": [{"uuid": USER, "alterId": 0}]}
        tls = {"enabled": True, "server_name": NAME, "certificate_path": stand.cert, "key_path": stand.key}
        if kind == "trojan":
            return out | {"type": "trojan", "users": [{"password": USER}], "tls": tls}
        user = {"uuid": USER} | ({"flow": FLOW} if is_vision(kind) else {})
        reality = {"enabled": True, "server_name": NAME, "reality": {
            "enabled": True, "handshake": {"server": "127.0.0.1", "server_port": stand.site(kind)},
            "private_key": PRIVATE, "short_id": [SHORT_ID]}}
        return out | {"type": "vless", "users": [user], "tls": tls if "tls" in kind else reality}
    return {"log": {"level": "debug"}, "inbounds": [inbound(*item) for item in ports.items()],
            "outbounds": [{"type": "direct"}]}


def mihomo_server(ports, stand):
    def listener(kind, port):
        out = {"name": kind, "listen": "127.0.0.1", "port": port}
        if kind in METHODS:
            return out | {"type": "shadowsocks", "cipher": METHODS[kind], "password": password(kind), "udp": True}
        if found := transport(kind):
            out |= {"grpc-service-name": "name"} if found[0] == "grpc" else {"ws-path": found[2]["path"]}
        if "vmess" in kind:
            return out | {"type": "vmess", "users": [{"username": "u", "uuid": USER, "alterId": 0}]}
        # It reads files only from its own folder, but takes the text itself.
        tls = {"certificate": pathlib.Path(stand.cert).read_text(), "private-key": pathlib.Path(stand.key).read_text()}
        if is_hy2(kind):
            mask = {"obfs": "salamander", "obfs-password": MASK} if kind == "hy2-obfs" else {}
            return out | {"type": "hysteria2", "users": {"u": USER}, "alpn": ["h3"]} | tls | mask
        if kind == "trojan":
            return out | {"type": "trojan", "users": [{"username": "u", "password": USER}]} | tls
        user = {"username": "u", "uuid": USER} | ({"flow": FLOW} if is_vision(kind) else {})
        reality = {"reality-config": {"dest": f"127.0.0.1:{stand.site(kind)}", "private-key": PRIVATE,
                                      "short-id": [SHORT_ID], "server-names": [NAME]}}
        return out | {"type": "vless", "users": [user]} | (tls if "tls" in kind else reality)
    return {"mode": "direct", "log-level": "debug", "listeners": [listener(*item) for item in ports.items()]}


def shoes_server(ports, stand):
    def carried(kind, inner):
        if not (found := transport(kind)):
            return inner
        if found[0] == "ws":
            return {"type": "websocket", "targets": [{"matching_path": "/w", "protocol": inner}]}
        return {"type": "xhttp", "path": "/x", "mode": "auto", "protocol": inner}

    def protocol(kind):
        if kind in METHODS:
            return {"type": "shadowsocks", "cipher": METHODS[kind], "password": password(kind), "udp_enabled": True}
        if "vmess" in kind:
            return carried(kind, {"type": "vmess", "cipher": "any", "user_id": USER, "udp_enabled": True})
        inner = {"type": "vless", "user_id": USER, "udp_enabled": True}
        if kind == "trojan":
            inner = {"type": "trojan", "password": USER, "udp_enabled": True}
        # It refuses an address as the borrowed site.
        target = {"cert": stand.cert, "key": stand.key} if is_tls(kind) else {
            "private_key": PRIVATE, "short_ids": [SHORT_ID], "dest": f"localhost:{stand.site(kind)}"}
        target |= {"protocol": carried(kind, inner)} | ({"vision": True} if is_vision(kind) else {})
        return {"type": "tls", "reality_targets" if "dest" in target else "tls_targets": {NAME: target}}
    return [{"address": f"127.0.0.1:{port}", "transport": "quic", "protocol": {
                "type": "hysteria2", "password": USER, "udp_enabled": True},
             "quic_settings": {"cert": stand.cert, "key": stand.key, "alpn_protocols": ["h3"]}} if is_hy2(kind) else
            {"address": f"127.0.0.1:{port}", "protocol": protocol(kind)} for kind, port in ports.items()]


def ss_rust_server(ports, stand):
    return {"servers": [{"address": "127.0.0.1", "port": port, "method": METHODS[kind],
                         "password": password(kind), "mode": "tcp_and_udp"} for kind, port in ports.items()]}


def ss_libev_server(ports, stand):
    (kind, port), = ports.items()
    return {"server": "127.0.0.1", "server_port": port, "method": METHODS[kind], "password": password(kind),
            "mode": "tcp_and_udp", "timeout": 300}


def trojan_server(ports, stand):
    (_, port), = ports.items()
    return {"run_type": "server", "local_addr": "127.0.0.1", "local_port": port, "remote_addr": "127.0.0.1",
            "remote_port": stand.fallback_port, "password": [USER], "log_level": 0,
            "ssl": {"cert": stand.cert, "key": stand.key, "sni": NAME, "alpn": ["h2", "http/1.1"]}}


# Web servers that hold the certificate and pass each path on to a proxy server without TLS: `ports` maps a
# kind to the port of the web server and the port behind it.

def nginx_front(ports, stand):
    def server(kind, port, behind):
        location = {
            "ws-tls": f"proxy_pass http://127.0.0.1:{behind}; proxy_http_version 1.1; "
                      'proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade"; '
                      "proxy_set_header Host $host; proxy_read_timeout 300s;",
            "grpc-tls": f"grpc_pass grpc://127.0.0.1:{behind}; grpc_read_timeout 300s; grpc_send_timeout 300s;"}
        body = location["ws-tls" if kind in ("ws-tls", "upgrade-tls") else "grpc-tls"]
        return (f"server {{ listen 127.0.0.1:{port} ssl http2; server_name {NAME}; ssl_certificate {stand.cert}; "
                f"ssl_certificate_key {stand.key}; client_max_body_size 0; client_body_timeout 300s; "
                f"location / {{ {body} }} }}\n")
    places = " ".join(f"{name}_temp_path {name};" for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    return ("daemon off; pid nginx.pid; error_log stderr info;\n"
            "events { worker_connections 4096; }\n"  # `beside` needs more than the usual 512
            f"http {{ access_log off; {places}\n"
            + "".join(server(kind, *pair) for kind, pair in ports.items()) + "}\n")


def haproxy_front(ports, stand):
    both = pathlib.Path(stand.cert).with_name("both.pem")
    both.write_text(pathlib.Path(stand.cert).read_text() + pathlib.Path(stand.key).read_text())
    text = ("defaults\n  mode http\n  timeout connect 5s\n  timeout client 300s\n  timeout server 300s\n"
            "  timeout tunnel 300s\n")
    for kind, (port, behind) in ports.items():
        h2 = "" if kind in ("ws-tls", "upgrade-tls") else " proto h2"
        text += (f"listen {kind}\n  bind 127.0.0.1:{port} ssl crt {both} alpn h2,http/1.1\n"
                 f"  server s 127.0.0.1:{behind}{h2}\n")
    return text


def caddy_front(ports, stand):
    text = "{\n  admin off\n  auto_https off\n}\n"
    for kind, (port, behind) in ports.items():
        scheme = "" if kind in ("ws-tls", "upgrade-tls") else "h2c://"
        text += (f"https://{NAME}:{port} {{\n  bind 127.0.0.1\n  tls {stand.cert} {stand.key}\n"
                 f"  reverse_proxy {scheme}127.0.0.1:{behind} {{\n    flush_interval -1\n  }}\n}}\n")
    return text


FAMILIES = {
    "hysteria": (hysteria_server, lambda program, config, home: [program, "server", "-c", config, "--disable-update-check"]),
    "nginx": (nginx_front, lambda program, config, home: [program, "-p", home, "-e", "stderr", "-c", config]),
    "haproxy": (haproxy_front, lambda program, config, home: [program, "-db", "-f", config]),
    "caddy": (caddy_front, lambda program, config, home: [program, "run", "--adapter", "caddyfile", "--config", config]),
    "xray": (xray_server, lambda program, config, home: [program, "run", "-c", config]),
    "sing-box": (sing_box_server, lambda program, config, home: [program, "run", "-c", config, "-D", home]),
    "mihomo": (mihomo_server, lambda program, config, home: [program, "-f", config, "-d", home]),
    "v2ray": (xray_server, lambda program, config, home: v2ray_command(program, config)),
    "ssserver": (ss_rust_server, lambda program, config, home: [program, "-c", config]),
    "ss-server": (ss_libev_server, lambda program, config, home: [program, "-c", config]),
    "trojan": (trojan_server, lambda program, config, home: [program, "-c", config]),
    "trojan-go": (trojan_server, lambda program, config, home: [program, "-config", config]),
    "shoes": (shoes_server, lambda program, config, home: [program, "--threads", "2", "--no-reload", config]),
}


# What a family has, when not everything; a kind of its own per process for those with one port.
EVERYWHERE = [link[0] for name, links in GROUPS.items()
              if name not in ("streams", "xhttp", "hy2", "hy2-obfs") for link in links]
KINDS = {
    **dict.fromkeys(("nginx", "haproxy", "caddy"), ["ws-tls", "grpc-tls", "upgrade-tls", "xhttp-tls"]),
    "xray": EVERYWHERE + [link[0] for name in ("streams", "xhttp") for link in GROUPS[name]],
    "hysteria": ["hy2", "hy2-obfs"],
    "sing-box": EVERYWHERE + ["hy2", "hy2-obfs", "ws-tls", "grpc-tls", "upgrade-tls", "grpc-reality", "vmess-ws"],
    "mihomo": EVERYWHERE + ["hy2", "hy2-obfs", "ws-tls", "grpc-tls", "grpc-reality", "vmess-ws"],
    "shoes": EVERYWHERE + ["hy2", "ws-tls", "vmess-ws", "xhttp-tls", "xhttp-reality"],
    "v2ray": ["trojan", "vmess", "ss-aes128", "ss-aes256", "ss-chacha", "ws-tls", "grpc-tls", "vmess-ws"],
    "ssserver": list(METHODS), "ss-server": ["ss-aes256"], "trojan": ["trojan"], "trojan-go": ["trojan"],
}


def v2ray_command(program, config):
    old = subprocess.run([program, "-version"], capture_output=True, text=True, timeout=20).stdout.startswith("V2Ray 4")
    return [program, "-config", config] if old else [program, "run", "-c", config]


def password(kind, user=USER):
    """2022 methods want a key in base64, the rest any text."""
    return base64.b64encode(hashlib.sha256(user.encode()).digest()[:16]).decode() if kind == "ss-2022" else user


def share_link(kind, port, fp, stand, user=USER, key=PUBLIC):
    at = f"127.0.0.1:{port}"
    if is_hy2(kind):
        mask = f"&obfs=salamander&obfs-password={MASK}" if kind == "hy2-obfs" else ""
        return f"hysteria2://{user}@{at}/?sni={NAME}&pinSHA256={stand.pin}{mask}#x"
    if kind == "tuic":
        return f"tuic://{user}:{user}@{at}?sni={NAME}&alpn=h3&congestion_control=bbr&insecure=1#x"
    if kind in METHODS:
        return f"ss://{METHODS[kind]}:{urllib.parse.quote(password(kind, user), safe='')}@{at}#x"
    if "vmess" in kind:
        body = {"v": "2", "ps": "x", "add": "127.0.0.1", "port": str(port), "id": user, "aid": "0",
                "scy": "auto", "net": "tcp", "type": "none", "tls": ""}
        if kind == "vmess-ws":
            body |= {"net": "ws", "path": "/w"}
        return "vmess://" + base64.b64encode(json.dumps(body).encode()).decode()
    if kind == "trojan":
        return f"trojan://{user}@{at}?type=tcp&security=tls&sni={NAME}&fp={fp}&pcs={stand.pin}#x"
    flow = f"&flow={FLOW}" if is_vision(kind) else ""
    found = transport(kind)
    head = f"vless://{user}@{at}?encryption=none&" + urllib.parse.urlencode(found[3] if found else {"type": "tcp"})
    if is_tls(kind):
        return f"{head}&security=tls&sni={NAME}&fp={fp}&pcs={stand.pin}{flow}#x"
    return f"{head}&security=reality&sni={NAME}&pbk={key}&sid={SHORT_ID}&fp={fp}{flow}#x"


def xray_client(kind, port, fp, listen, stand, user=USER, key=PUBLIC):
    server = {"address": "127.0.0.1", "port": port}
    stream = xray_stream(kind)
    if kind in METHODS:
        out = {"protocol": "shadowsocks", "settings": {"servers": [
            server | {"method": METHODS[kind], "password": password(kind, user)}]}}
    elif kind == "trojan":
        out = {"protocol": "trojan", "settings": {"servers": [server | {"password": user}]}}
    elif "vmess" in kind:
        out = {"protocol": "vmess", "settings": {"vnext": [server | {"users": [{"id": user, "security": "auto"}]}]}}
    else:
        account = {"id": user, "encryption": "none"} | ({"flow": FLOW} if is_vision(kind) else {})
        out = {"protocol": "vless", "settings": {"vnext": [server | {"users": [account]}]}}
        stream |= {"security": "reality", "realitySettings": {
            "serverName": NAME, "publicKey": key, "shortId": SHORT_ID, "fingerprint": fp}}
    if is_tls(kind):
        stream = xray_stream(kind) | {"security": "tls", "tlsSettings": {
            "serverName": NAME, "fingerprint": fp, "pinnedPeerCertSha256": stand.pin}}
    return {"log": {"loglevel": "info"},
            "inbounds": [{"listen": "127.0.0.1", "port": listen, "protocol": "socks",
                          "settings": {"udp": True, "ip": "127.0.0.1"}}],
            "outbounds": [out | {"streamSettings": stream}]}


class Process:
    """A program with its log; it is ready when `port` answers. Without a port (UDP): when it still runs
    after a moment."""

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
            if self.port is None:
                await asyncio.sleep(1.5)
                if self.child.poll() is None:
                    return self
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
        self.cert, self.key = cert, key
        self.pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pathlib.Path(cert).read_text())).hexdigest()
        contexts = [ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) for _ in range(2)]
        for context in contexts:
            context.load_cert_chain(cert, key)
            context.set_alpn_protocols(["h2", "http/1.1"])
        contexts[0].set_ecdh_curve("X25519")  # and no other group
        self.servers = [await asyncio.start_server(*args, "127.0.0.1", 0, **more) for args, more in (
            ((self.front,), {"ssl": contexts[0]}), ((self.front,), {"ssl": contexts[1]}), ((self.echo,), {}), ((self.http,), {}), ((self.fallback,), {}),
            ((self.source,), {}))]
        self.old_site, self.new_site, self.echo_port, self.http_port, self.fallback_port, self.source_port = (
            s.sockets[0].getsockname()[1] for s in self.servers)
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
    async def source(reader, writer):
        """`D`: LONG bytes. Anything else: that byte back."""
        try:
            word = await reader.readexactly(1)
            if word == b"D":
                for _ in range(0, LONG, 60_000):
                    writer.write(bytes(60_000))
                    await writer.drain()
            else:
                writer.write(word)
            await reader.read()
        except (OSError, asyncio.IncompleteReadError):
            pass
        writer.close()

    async def http(self, reader, writer):
        await self.answer(reader, writer, b"204 No Content")

    async def fallback(self, reader, writer):
        """The site a Trojan server shows to strangers."""
        await self.answer(reader, writer, b"404 Not Found")

    @staticmethod
    async def answer(reader, writer, status):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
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

async def there_and_back(port, stand, size=BIG):
    """Writes of many sizes, both ways at once."""
    reader, writer, _ = await socks(port, 1, stand.echo_port)
    data = bytes(i % 251 for i in range(251)) * (size // 251)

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
    count = 0
    try:
        # Where the server cannot hear of our end or keeps the connection, the client ends it after 7 s of silence.
        while data := await asyncio.wait_for(reader.read(65536), 12):
            count += len(data)
    except TimeoutError:
        raise Failed(f"{count} of 100000 bytes after our end, and no end from the server") from None
    finally:
        writer.close()
    if count != 100_000:
        raise Failed(f"{count} of 100000 bytes after our end")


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
                raise Failed(f"another answer to {size} bytes: {len(answer) - len(head)} bytes")
    finally:
        transport.close()
        control.close()


async def beside(port, stand):
    """A long download while short connections come and go in bursts, all over the same connection to the server."""
    came, good, wrong = 0, 0, []
    reader, writer, _ = await socks(port, 1, stand.source_port)

    async def short():
        one, other, _ = await socks(port, 1, stand.source_port)
        try:
            other.write(b"S")
            if await asyncio.wait_for(one.readexactly(1), WAIT) != b"S":
                raise Failed("other bytes came back")
        finally:
            other.close()

    async def bursts():
        nonlocal good
        while came < LONG and not wrong:
            for result in await asyncio.gather(*(short() for _ in range(BURST)), return_exceptions=True):
                if result is None:
                    good += 1
                else:
                    wrong.append(str(result) or type(result).__name__)

    writer.write(b"D")
    others = asyncio.create_task(bursts())
    try:
        while came < LONG and (data := await asyncio.wait_for(reader.read(1 << 18), WAIT)):
            came += len(data)
        if came >= LONG:
            await others
    except (OSError, TimeoutError) as error:
        wrong.append(str(error) or type(error).__name__)
    finally:
        others.cancel()
        await asyncio.gather(others, return_exceptions=True)
        writer.close()
    if came < LONG or wrong:
        raise Failed(f"{came} of {LONG} bytes, {good} short ones answered, {len(wrong)} not")
    if not good:
        raise Failed("no short connection fitted beside the download")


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


def check_connections(config):
    """The reference, told to check its shared connections every 10 s."""
    stream = config["outbounds"][0]["streamSettings"]
    if "grpcSettings" in stream:
        stream["grpcSettings"] = stream["grpcSettings"] | {"idle_timeout": 10, "health_check_timeout": 10}
    if "xhttpSettings" in stream:
        stream["xhttpSettings"] = stream["xhttpSettings"] | {"extra": {"xmux": {
            # One value given, the others lose their defaults, so here they are, as its documentation has them.
            "maxConcurrency": "16-32", "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000", "hKeepAlivePeriod": 10}}}
    return config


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
            path.write_text(share_link(self.kind, self.port, self.fp, self.lab.stand, **changes) + "\n")
            command = [self.lab.zray, "run", "-links", path, "-listen", f"127.0.0.1:{listen}"]
        elif is_hy2(self.kind):
            path = path.with_suffix(".json")
            path.write_text(json.dumps(sing_box_client(self.kind, self.port, listen, self.lab.stand, **changes)))
            command = [self.lab.sing_box, "run", "-c", path, "-D", self.folder]
        else:
            path = path.with_suffix(".json")
            path.write_text(json.dumps(xray_client(self.kind, self.port, self.fp, listen, self.lab.stand, **changes)))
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
            self.result["tcp"] = await verdict(there_and_back(port, stand, BIG if self.full else SMALL))
        if not is_ok(self.result["tcp"]):  # the other steps would only repeat it
            if self.core == "zray":
                self.result["tcp"] += f" ({(await self.check())[1]})"
            else:
                self.lab.notes.append(f"--- {self.server['id']} {self.name}: {self.client.tail(400)}")
            if idle:
                idle.cancel()
            self.full = False
        if self.full and self.lab.only_beside:
            idle.cancel()
        elif self.full:
            self.result["half-close"] = await verdict(half_close(port, stand))
            self.result["udp"] = await verdict(datagrams(port, stand), 30)
            self.result["wrong user"] = await self.refusal("user", user=STRANGER)
            if self.kind in ("vision", "plain") or self.kind.endswith("-reality"):
                self.result["wrong key"] = await self.refusal("key", key=WRONG_PUBLIC)
            self.result["idle"] = await idle

    async def beside(self):
        """Behind a web server of its own, where every connection is a stream of a shared one."""
        if self.full and self.client:
            async with self.lab.alone:
                for number in range(1, ROUNDS + 1):
                    try:
                        client = await self.run_client(f"{self.name}-beside-{number}")
                    except RuntimeError as error:
                        self.result["beside"] = str(error)
                        return
                    got = await verdict(beside(client.port, self.lab.stand), 60)
                    client.stop()
                    if not is_ok(got):
                        self.result["beside"] = f"client {number} of {ROUNDS}: {got}"
                        return
                self.result["beside"] = "ok"

    async def check(self, **changes):
        """`zray check`: whether a request got through, and why not."""
        path = self.folder / f"{self.name}-check"
        path.write_text(share_link(self.kind, self.port, self.fp, self.lab.stand, **changes) + "\n")
        child = await asyncio.create_subprocess_exec(
            str(self.lab.zray), "check", str(path), "-tries", "1", "-timeout", "15",
            "-url", f"http://127.0.0.1:{self.lab.stand.http_port}/", stdout=asyncio.subprocess.PIPE)
        line = json.loads((await child.communicate())[0])
        if line["ok"]:
            return line["status"] == 204, f"an answer of another site, {line['status']}"
        return False, f"{line['stage']}: {line['reason']}"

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
        self.sing_box = shutil.which("sing-box")
        self.idle = options.idle
        self.only_beside = getattr(options, "beside", False)
        self.notes = []  # why the reference failed
        self.busy, self.short = asyncio.Semaphore(3), asyncio.Semaphore(6)
        self.alone = asyncio.Semaphore(1)

    def parts(self, server):
        """The links of each process a server needs."""
        kinds = KINDS.get(server["family"])
        for links in GROUPS.values():
            links = [x for x in links if (kinds is None or x[0] in kinds)
                     and (not self.only_beside or "behind" in server and x[0] in ("xhttp-tls", "grpc-tls"))
                     and x[0].split("-")[0] not in server.get("lacks", [])
                     and (not self.options.link or any(t in f"{x[0]}-{x[1]}" for t in self.options.link))]
            if links:
                yield links

    async def test(self, server, program, links):
        folder = self.folder / f"{server['id']}-{links[0][0]}"
        folder.mkdir()
        ports = {kind: free_port() for kind in dict.fromkeys(x[0] for x in links)}
        config, command = FAMILIES[server["family"]]
        behind = None
        if "behind" in server:
            inner = xray_server({kind: free_port() for kind in ports}, self.stand)
            for inbound in inner["inbounds"]:
                del inbound["streamSettings"]["security"], inbound["streamSettings"]["tlsSettings"]
            path = folder / "behind.json"
            path.write_text(json.dumps(inner))
            inside = [inbound["port"] for inbound in inner["inbounds"]]
            behind = Process("behind", [server["behind"], "run", "-c", path], inside[0], folder)
            config = config({kind: (port, place) for (kind, port), place in zip(ports.items(), inside)}, self.stand)
        else:
            config = json.dumps(config(ports, self.stand))
        path = folder / "server.json"
        path.write_text(config)
        process = Process("server", command(program, path, folder),
                          None if is_hy2(links[0][0]) else next(iter(ports.values())), folder)
        reference = self.sing_box if is_hy2(links[0][0]) else self.xray
        cores = [core for core, program in (("zray", self.zray), ("xray", reference)) if program]
        cells = [Cell(self, core, server, *link, ports[link[0]], folder) for link in links for core in cores
                 # The reference has no TLS 1.3 under this name, and REALITY needs it.
                 if (core, link[1]) != ("xray", "android")]
        try:
            if behind:
                await behind.start()
            await process.start()
            await asyncio.gather(*(cell.work() for cell in cells))
            if self.only_beside:
                await asyncio.gather(*(cell.beside() for cell in cells))
            process.stop()
            await process.start()
            await asyncio.gather(*(cell.after_restart() for cell in cells))
            error = None
        except RuntimeError as caught:
            error = str(caught)
        finally:
            process.stop()
            if behind:
                behind.stop()
            for cell in cells:
                if cell.client:
                    cell.client.stop()
        return {"server": server, "error": error, "log": process.tail(4000), "cells": cells}


def is_the_servers(server, kind, step, verdict):
    """A difference that belongs to the server: shown in the table, not ours to mend."""
    # It loses the first byte that comes right after its 101 (lab/first_byte.py). 1.14.10 does not,
    # and goes the same way through this client, so a loss of ours would still be seen there.
    return (server["id"], kind, step, verdict) == ("sing-box-1.12.12", "upgrade-tls", "udp", "no answer to 1 bytes")


def is_ok(verdict):
    return verdict.startswith("ok")


def report(results, with_reference=False):
    """A row per server and link, and what is ours to mend."""
    lines, ours = ["A cell other than ok in a green run is a known case, see docs/compat.md.", ""], []
    lines += ["| server | used by | link | fp | " + " | ".join(STEPS) + " |", "|---" * (4 + len(STEPS)) + "|"]
    for result in results:
        server = result["server"]
        if result["error"]:
            lines.append(f"| {server['id']} | {server['seen']} | {result['cells'][0].kind} | did not start |")
            ours.append(f"{server['id']} {result['cells'][0].kind}: {result['error']}")
            continue
        by = {(c.kind, c.fp, c.core): c.result for c in result["cells"]}
        for kind, fp in dict.fromkeys((c.kind, c.fp) for c in result["cells"]):
            zray, xray = by.get((kind, fp, "zray")), by.get((kind, fp, "xray"))
            row = []
            for step in STEPS:
                a, b = (zray or {}).get(step), (xray or {}).get(step)
                note = a or ""
                if with_reference and b is not None and not (a and is_ok(b)):
                    note = f"{note}; reference: {b}" if note else f"reference: {b}"
                row.append(re.sub(r"[|\n]", " ", note)[:160])
                if (a and not is_ok(a) and (b is None or is_ok(b))
                        and not is_the_servers(server, kind, step, a)):
                    ours.append(f"{server['id']} {kind} {fp}, {step}: {a}")
            lines.append(f"| {server['id']} | {server['seen']} | {kind} | {fp} | " + " | ".join(row) + " |")
    return "\n".join(lines), ours


def get_programs(servers, local, cache):
    """The program of each server; servers with another one `behind` get its program there."""
    install(servers)
    with ThreadPoolExecutor(6) as pool:
        programs = list(pool.map(lambda x: local.get(x["id"]) or fetch(x, cache), servers))
    known = {x["id"]: x for x in json.loads((HERE / "servers.json").read_text())}
    for server, program in zip(servers, programs):
        if "behind" in server:  # from here on the program, not its name
            server["behind"] = fetch(known[server["behind"]], cache)
        if not program:
            print(f"{server['id']}: skipped, no program")
    return dict(zip((x["id"] for x in servers), programs))


async def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--server", action="append", default=[], help="only servers whose id contains TEXT")
    parser.add_argument("--link", action="append", default=[], help="only links whose name contains TEXT")
    parser.add_argument("--local", action="append", default=[], metavar="ID=PATH")
    parser.add_argument("--cache", default=os.path.expanduser("~/.cache/zray-compat"))
    parser.add_argument("--idle", type=int, default=30, help="seconds of silence on an open connection")
    parser.add_argument("--beside", action="store_true",
                        help="only short connections beside a long download, behind nginx, haproxy and Caddy; "
                             "wants `ip link set lo mtu 1500`")
    parser.add_argument("--part", help="K/N: every N-th process from the K-th, for runs side by side")
    parser.add_argument("--report", help="also write the table here")
    parser.add_argument("--reference", action="store_true", help="show the reference's side too; not for public runs")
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
    with tempfile.TemporaryDirectory(prefix="zray-compat-") as folder:
        lab = Lab(options, pathlib.Path(folder))
        jobs = [(server, links) for server in servers for links in lab.parts(server)]
        if options.part:
            part, parts = map(int, options.part.split("/"))
            jobs = jobs[part - 1::parts]
        servers = [x for x in servers if any(server is x for server, _ in jobs)]
        programs = get_programs(servers, local, cache)
        if not local and any(is_hy2(links[0][0]) for _, links in jobs):
            known = json.loads((HERE / "servers.json").read_text())
            lab.sing_box = fetch(next(x for x in known if x["family"] == "sing-box"), cache)
        print(f"{len(servers)} servers ready after {time.monotonic() - started:.0f} s", flush=True)
        lab.stand = await Stand().start(lab.folder)
        slots = asyncio.Semaphore(24)  # mostly silent; `busy` and `short` bound the load

        async def one(server, program, links):
            async with slots:
                return await lab.test(server, program, links)

        results = await asyncio.gather(*(
            one(server, programs[server["id"]], links) for server, links in jobs if programs[server["id"]]))
    table, ours = report(results, options.reference)
    if "GITHUB_ACTIONS" in os.environ:  # there every program can be had: a missing one is a hole in the table
        ours += [f"{server['id']}: no program" for server in servers if not programs[server["id"]]]
    print(table)
    if options.reference:  # both clients are in the server's log
        for result in results:
            if any(line.startswith(result["server"]["id"] + " ") for line in ours):
                print(f"\n--- {result['server']['id']}\n{result['log']}")
        print("\n".join(lab.notes[:12]))
    if options.report:
        pathlib.Path(options.report).write_text(table + "\n")
    print(f"\n{len(ours)} to mend, {time.monotonic() - started:.0f} s\n" + "\n".join(ours))
    return bool(ours)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
