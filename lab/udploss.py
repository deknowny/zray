"""Many first datagrams through one link: how many get no answer, and what the server wrote then."""
import argparse, asyncio, json, os, pathlib, sys, tempfile, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat

async def one(port, stand):
    _, control, relay = await compat.socks(port, 3, 0)
    transport, inbox = await asyncio.get_running_loop().create_datagram_endpoint(compat.Inbox, remote_addr=("127.0.0.1", relay))
    head = b"\0\0\0\x01\x7f\0\0\x01" + stand.udp_port.to_bytes(2, "big")
    out = []
    try:
        for word in (b"1", b"2"):  # the second tells a dead session from a lost datagram
            transport.sendto(head + word)
            try:
                await asyncio.wait_for(inbox.queue.get(), 4); out.append(1)
            except TimeoutError:
                out.append(0)
    finally:
        transport.close(); control.close()
    return tuple(out)

def udp_sockets(pid):
    """UDP sockets of the whole machine and of the server."""
    everywhere = {line.split()[9] for name in ("udp", "udp6") for line in open(f"/proc/net/{name}").readlines()[1:]}
    links = []
    for entry in os.scandir(f"/proc/{pid}/fd"):
        try:
            links.append(os.readlink(entry.path))
        except OSError:
            pass
    return len(everywhere), sum(f"socket:[{x}]" in links for x in everywhere) if len(links) < 500 else len(
        everywhere & {x[8:-1] for x in links if x.startswith("socket:[")})

async def main():
    lab_folder = pathlib.Path(tempfile.mkdtemp())
    lab = compat.Lab(argparse.Namespace(idle=0, link=[]), lab_folder)
    lab.stand = await compat.Stand().start(lab_folder)
    cache = pathlib.Path(os.path.expanduser("~/.cache/zray-compat")); cache.mkdir(parents=True, exist_ok=True)
    kind = sys.argv[1]
    for server in json.loads((compat.HERE / "servers.json").read_text()):
        if server["id"] not in sys.argv[2:]: continue
        folder = lab_folder / server["id"]; folder.mkdir()
        port = compat.free_port(); path = folder / "server.json"
        config, command = compat.FAMILIES[server["family"]]
        path.write_text(json.dumps(config({kind: port}, lab.stand)))
        process = compat.Process("server", command(compat.fetch(server, cache), path, folder), port, folder)
        await process.start()
        seen, end, bad = {}, time.monotonic() + 75, []
        async def worker(n):
            turn = 0
            while time.monotonic() < end:
                turn += 1
                cell = compat.Cell(lab, os.environ.get("CORE", "zray"), server, kind, "chrome", True, port, folder)
                client = await cell.run_client(f"c{n}-{turn}")
                for k in range(6):
                    size = process.log.stat().st_size
                    began = time.monotonic()
                    try:
                        got = await one(client.port, lab.stand)
                    except (OSError, asyncio.IncompleteReadError, compat.Failed) as error:
                        got = "no association"
                        await asyncio.sleep(0.2)
                        fds = len(os.listdir(f"/proc/{client.child.pid}/fd")) if client.child.poll() is None else None
                        print("REFUSED", server["id"], n, turn, k, repr(error), f"after {time.monotonic() - began:.3f} s,",
                              "exit code", client.child.poll(), "descriptors", fds, "UDP sockets (all, server)", udp_sockets(process.child.pid), "| client:", client.tail(600), flush=True)
                    seen[got] = seen.get(got, 0) + 1
                    if got not in ((1, 1), "no association"):
                        bad.append((n, turn, k, got, process.log.read_text(errors="replace")[size:][:1800], client.tail(300)))
                client.stop()
        async def watch():
            while True:
                print("SOCKETS", server["id"], f"{75 - end + time.monotonic():.0f} s,", sum(seen.values()), "attempts, UDP sockets (all, server)",
                      udp_sockets(process.child.pid), flush=True)
                await asyncio.sleep(15)
        watching = asyncio.create_task(watch())
        await asyncio.gather(*(worker(n) for n in range(4)))
        watching.cancel()
        process.stop()
        print("RESULT", server["id"], kind + "/" + os.environ.get("CORE", "zray"), seen, flush=True)
        for item in bad[:3]: print("BAD", *item[:4]); print(item[4]); print("client:", item[5])
asyncio.run(main())
