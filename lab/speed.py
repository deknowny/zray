"""How much a client can carry and what it costs: speed, processor, memory, many connections.

    XRAY=... ZRAY=... OUT=result.jsonl python3 -I lab/speed.py [LAB_FOLDER] [KIND ...]
    python3 -I lab/speed.py --table result.jsonl...

ZRAY and XRAY are the programs themselves. LAB_FOLDER holds compat.py, whose servers and links are
used here; by default the folder of this file. One server (XRAY) for both clients, no added delay,
everything on 127.0.0.1, so the numbers show the work of the programs and not of a network. In every
round each kind of link goes through both clients in a random order, each time with a new process.

The data inside is not TLS, as in a messenger with its own encryption: Vision cannot hand a
connection over to the kernel here, and with a browser its numbers would be others.

`bare` is the same exchange without a proxy: a speed close to it shows the lab, not the client.
BUDGET (seconds, 230) is hard: rounds stop, and everything started here is killed.
"""
import asyncio
import ctypes
import json
import multiprocessing
import os
import pathlib
import random
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time

MB = 1_000_000
SIZE = int(os.environ.get("SIZE_MB", "200")) * MB
MANY = int(os.environ.get("MANY", "100"))
PIECE = 64_000  # bytes each of MANY connections downloads
ROUNDS = int(os.environ.get("ROUNDS", "5"))
BUDGET = float(os.environ.get("BUDGET", "230"))
PATIENCE = 15  # seconds without a byte
KINDS = ["vision", "plain", "xhttp-reality", "grpc-reality", "ws-tls", "xhttp-tls", "trojan", "vmess-ws", "ss-aes256", "ss-chacha"]


INNER_TLS = os.environ.get("INNER_TLS") == "1"  # the application speaks TLS 1.3 itself, as a browser does


def inside(sock):
    """The application's own TLS inside the tunnel, when it is asked for."""
    if not INNER_TLS:
        return sock
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context.wrap_socket(sock, server_hostname="inner.test")


# The far end, in a process of its own: `D n` sends n bytes, `U n` takes n bytes and says so.

def far_end(pipe):
    block = bytes(range(256)) * 4096
    if INNER_TLS:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.TemporaryDirectory() as home:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                            "-keyout", f"{home}/key", "-out", f"{home}/cert", "-days", "2", "-subj", "/CN=inner.test"],
                           check=True, capture_output=True)
            context.load_cert_chain(f"{home}/cert", f"{home}/key")

    def serve(sock):
        if INNER_TLS:
            try:
                sock = context.wrap_socket(sock, server_side=True)
            except OSError:
                sock.close()
                return
        with sock:
            try:
                line = b""
                while not line.endswith(b"\n"):
                    byte = sock.recv(1)
                    if not byte:
                        return
                    line += byte
                way, left = line.split()[0], int(line.split()[1])
                if way == b"D":
                    while left:
                        left -= sock.send(memoryview(block)[:min(left, len(block))])
                    sock.recv(1)  # the client closes
                    return
                buffer = bytearray(1 << 20)
                while left:
                    got = sock.recv_into(buffer, min(left, len(buffer)))
                    if not got:
                        return
                    left -= got
                sock.sendall(b"k")
                sock.recv(1)
            except OSError:
                pass

    server = socket.create_server(("127.0.0.1", 0), backlog=1024)
    pipe.send(server.getsockname()[1])
    while True:
        sock, _ = server.accept()
        threading.Thread(target=serve, args=(sock,), daemon=True).start()


def exactly(sock, count):
    data = b""
    while len(data) < count:
        more = sock.recv(count - len(data))
        if not more:
            raise OSError("closed early")
        data += more
    return data


def exchange(proxy, target, way, size):
    """One connection of an application; seconds to the first byte (or the receipt) and to the end."""
    start = time.monotonic()
    with socket.create_connection(("127.0.0.1", proxy or target), timeout=PATIENCE) as sock:
        if proxy:
            sock.sendall(b"\x05\x01\x00")
            exactly(sock, 2)
            sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target.to_bytes(2, "big"))
            if (code := exactly(sock, 10)[1]):
                raise OSError(f"socks {code}")
        sock = inside(sock)
        sock.sendall(b"%s %d\n" % (way, size))
        if way == b"U":
            block, left = memoryview(bytes(range(256)) * 4096), size
            while left:
                left -= sock.send(block[:min(left, len(block))])
            exactly(sock, 1)
            first = time.monotonic() - start
        else:
            buffer, first, left = bytearray(1 << 20), None, size
            while left:
                got = sock.recv_into(buffer, min(left, len(buffer)))
                if not got:
                    raise OSError("closed early")
                first = first or time.monotonic() - start
                left -= got
        took = time.monotonic() - start
        sock.close()
        return first, took


def crowd(proxy, target):
    """MANY connections at once: how many got everything, the median and the last of them."""
    took, errors, gate = [], [], threading.Barrier(MANY + 1)

    def one():
        gate.wait()
        try:
            took.append(exchange(proxy, target, b"D", PIECE)[1])
        except OSError as error:
            errors.append(str(error)[:60])

    threads = [threading.Thread(target=one, daemon=True) for _ in range(MANY)]
    for thread in threads:
        thread.start()
    gate.wait()
    for thread in threads:
        thread.join()
    return {"many_ok": len(took), "many_median": round(statistics.median(took), 4) if took else None,
            "many_last": round(max(took), 4) if took else None, "errors": sorted(set(errors))[:3]}


# What a process used so far.

if sys.platform == "darwin":
    LIBC = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    ratio = (ctypes.c_uint32 * 2)()
    LIBC.mach_timebase_info(ctypes.byref(ratio))
    TICK = ratio[0] / ratio[1]


def cpu_ms(pid):
    if sys.platform != "darwin":
        fields = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) * 1000 / os.sysconf("SC_CLK_TCK")
    info = (ctypes.c_uint64 * 40)()
    if LIBC.proc_pid_rusage(pid, 0, ctypes.byref(info)):
        raise OSError("no such process")
    return (info[2] + info[3]) * TICK / 1e6  # after the 16 bytes of the uuid: user, system


def rss_mb(pid):
    return round(int(subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True).stdout) / 1024, 1)


def end(process):
    """Kills it; the most memory it ever held, MB."""
    process.child.kill()
    _, status, usage = os.wait4(process.child.pid, 0)
    process.child.returncode = os.waitstatus_to_exitcode(status)
    process.child = None
    return round(usage.ru_maxrss / (1 << 20 if sys.platform == "darwin" else 1 << 10), 1)


def machine(own=()):
    """The load and what else is busy: processes of others that take over a fifth of a processor."""
    rows = subprocess.run(["ps", "-A", "-o", "pid=,%cpu=,comm="], capture_output=True, text=True).stdout.splitlines()
    others = []
    for pid, cpu, name in (row.split(None, 2) for row in rows if len(row.split(None, 2)) == 3):
        if int(pid) not in own and float(cpu.replace(",", ".")) > 20:
            others.append([name.rsplit("/", 1)[-1][:30], round(float(cpu.replace(",", ".")))])
    return {"load": [round(x, 1) for x in os.getloadavg()], "others": sorted(others, key=lambda x: -x[1])[:8]}


def measure(process, server, proxy, target):
    pid, row = process.child.pid, {"rss_idle": rss_mb(process.child.pid)}
    row["first"] = round(exchange(proxy, target, b"D", 1000)[0], 4)
    for name, way in (("down", b"D"), ("up", b"U")):
        mine, its = cpu_ms(pid), cpu_ms(server)
        took = exchange(proxy, target, way, SIZE)[1]
        row |= {f"{name}_mb_s": round(SIZE / MB / took, 1),
                f"{name}_cpu_s_gb": round((cpu_ms(pid) - mine) / SIZE * MB, 3),
                f"{name}_server_cpu_s_gb": round((cpu_ms(server) - its) / SIZE * MB, 3)}
    row["rss_flow"] = rss_mb(pid)
    mine = cpu_ms(pid)
    row |= crowd(proxy, target)
    row["many_cpu_ms"] = round(cpu_ms(pid) - mine, 1)
    row["rss_many"] = rss_mb(pid)
    return row


async def main():
    arguments = sys.argv[1:]
    folder = pathlib.Path(__file__).resolve().parent
    if arguments and os.path.isdir(arguments[0]):
        folder = pathlib.Path(arguments.pop(0)).resolve()
    sys.path.insert(0, str(folder))
    import compat

    kinds = arguments or KINDS
    programs = {"xray": os.environ["XRAY"], "zray": os.environ["ZRAY"]}
    until, order, started = time.monotonic() + BUDGET, random.Random(), []
    ours, theirs = multiprocessing.Pipe()
    far = multiprocessing.Process(target=far_end, args=(theirs,), daemon=True)
    far.start()
    target = ours.recv()

    with tempfile.TemporaryDirectory() as home, open(os.environ["OUT"], "a", encoding="utf-8") as out:
        home = pathlib.Path(home)

        def say(**row):
            print(json.dumps(row), file=out, flush=True)

        async def program(name, command, port):
            process = compat.Process(name, command, port, home)
            started.append(process)
            return await process.start()

        def written(name, config):
            path = home / name
            path.write_text(config if isinstance(config, str) else json.dumps(config | {"log": {"loglevel": "warning"}}))
            return path

        try:
            stand = await compat.Stand().start(home)
            ports = {kind: compat.free_port() for kind in kinds}
            server = await program("server", [programs["xray"], "run", "-c", written("server.json", compat.xray_server(ports, stand))],
                                   ports[kinds[0]])
            say(start=True, size=SIZE, many=MANY, kinds=kinds, cpus=os.cpu_count(), machine=machine(), programs=programs)
            for turn in range(ROUNDS):
                say(round=turn, machine=machine(), bare={
                    name: round(SIZE / MB / (await asyncio.to_thread(exchange, None, target, way, SIZE))[1], 1)
                    for name, way in (("down", b"D"), ("up", b"U"))})
                for kind in order.sample(kinds, len(kinds)):
                    for client in order.sample(list(programs), len(programs)):
                        if time.monotonic() > until:
                            say(stopped="out of time", round=turn)
                            return
                        listen, tag = compat.free_port(), f"{client}-{kind}-{turn}"
                        if client == "xray":
                            config = compat.xray_client(kind, ports[kind], "chrome", listen, stand)
                            command = [programs[client], "run", "-c", written(tag + ".json", config)]
                        else:
                            links = written(tag, compat.share_link(kind, ports[kind], "chrome", stand) + "\n")
                            command = [programs[client], "run", "-links", links, "-listen", f"127.0.0.1:{listen}"]
                        row, process = {"round": turn, "client": client, "kind": kind}, None
                        row["before"] = machine({os.getpid(), far.pid, server.child.pid})
                        try:
                            process = await program(tag, command, listen)
                            row |= await asyncio.to_thread(measure, process, server.child.pid, listen, target)
                        except (OSError, RuntimeError, ValueError) as error:
                            row["error"] = f"{type(error).__name__}: {error}"[:300]
                        row["after"] = machine({os.getpid(), far.pid, server.child.pid} | (
                            {process.child.pid} if process and process.child else set()))
                        if process and process.child:
                            row["rss_peak"] = end(process)
                        say(**row)
            say(done=True, machine=machine())
        finally:
            for process in started:
                process.stop()
            far.kill()


async def limited():
    """The budget holds even if a program hangs."""
    try:
        await asyncio.wait_for(main(), BUDGET + 10)
    except TimeoutError:
        print("stopped: over the budget", file=sys.stderr)


SHOWN = [("first", "first answer, no network delay, ms", 1000), ("down_mb_s", "down, MB/s", 1), ("up_mb_s", "up, MB/s", 1),
         ("down_cpu_s_gb", "processor per GB down, s", 1), ("up_cpu_s_gb", "processor per GB up, s", 1),
         ("rss_idle", "memory after the start, MB", 1), ("rss_flow", "memory after the flow, MB", 1),
         ("rss_peak", "most memory, MB", 1), ("many_ok", "many at once, answered", 1),
         ("many_last", "many at once, the last, ms", 1000), ("many_cpu_ms", "many at once, processor, ms", 1)]


def table(names):
    """Medians with the spread. A difference counts only when the spreads do not meet."""
    rows = [json.loads(line) for name in names for line in open(name, encoding="utf-8")]
    seen = [row for row in rows if "client" in row]
    for row in rows:
        if "bare" in row:
            print(f"no proxy, round {row['round']}: {row['bare']} {row['machine']}")
    loads = [row[when]["load"][0] for row in seen for when in ("before", "after")]
    noisy = [row for row in seen if row["before"]["others"] or row["after"]["others"]]
    print(f"load {min(loads)}..{max(loads)}; beside {len(noisy)} of {len(seen)} runs somebody else was busy: "
          + ", ".join(sorted({name for row in noisy for when in ("before", "after") for name, _ in row[when]["others"]})))
    for kind in dict.fromkeys(row["kind"] for row in seen):
        print(f"\n{kind}")
        for key, title, scale in SHOWN:
            line, spans = [], {}
            for client in ("zray", "xray"):
                values = [row[key] * scale for row in seen if row["kind"] == kind and row["client"] == client and row.get(key) is not None]
                if values:
                    spans[client] = min(values), max(values)
                    line.append(f"{client} {statistics.median(values):.4g} ({min(values):.4g}..{max(values):.4g}, {len(values)})")
                else:
                    line.append(f"{client} none")
            verdict = ""
            if len(spans) == 2:
                (low, high), (its_low, its_high) = spans["zray"], spans["xray"]
                more_is_better = key.endswith("mb_s") or key == "many_ok"
                if low > its_high or high < its_low:
                    verdict = "better" if (low > its_high) == more_is_better else "WORSE"
                else:
                    verdict = "same"
            print(f"  {title}: {'; '.join(line)} {verdict}")
        for error in sorted({f"{row['client']}: {row.get('error') or row['errors']}" for row in seen
                             if row["kind"] == kind and (row.get("error") or row.get("errors"))}):
            print(f"  error {error}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--table"]:
        table(sys.argv[2:])
    else:
        asyncio.run(limited())
        sys.stdout.flush()
        os._exit(0)
