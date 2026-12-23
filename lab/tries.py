"""How many connections does this client need for its first request? One that a server refuses and that is asked again in
another form looks like any other `ok` in the table of lab/compat.py; here a relay in front of the server counts them.

    ZRAY=... python3 -I lab/tries.py [--server TEXT]... [--link TEXT]... [--part K/N] [--report FILE]
"""
import asyncio
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compat  # noqa: E402
import soak  # noqa: E402


class Counted(compat.Cell):
    async def work(self):
        self.seen = []
        async with self.lab.short:
            relay = await soak.Relay(self.port).start()
            self.port = relay.port
            try:
                self.client = await self.run_client(self.name)
            except RuntimeError as error:
                self.seen.append(str(error))
                return
            for _ in range(3):  # what the first one taught is remembered by the process
                before = relay.opened
                got = await compat.verdict(compat.there_and_back(self.client.port, self.lab.stand, 5020), 30)
                self.seen.append(f"{got}, {relay.opened - before}")
            self.client.stop()
            self.client = None

    async def after_restart(self):
        pass


def report(results, *_):
    lines = ["Result and connections opened, for three requests one after another in one process.", "",
             "| server | link | fp | first | second | third |", "|---" * 6 + "|"]
    for result in results:
        name = result["server"]["id"]
        if result["error"]:
            lines.append(f"| {name} | | | {result['error']} | | |")
        lines += [f"| {name} | {cell.kind} | {cell.fp} | " + " | ".join(cell.seen) + " |" for cell in result["cells"] if hasattr(cell, "seen")]
    return "\n".join(lines), []


if __name__ == "__main__":
    os.environ.pop("XRAY", None)
    compat.Cell, compat.report, compat.shutil.which = Counted, report, (lambda real: lambda x: None if x == "xray" else real(x))(compat.shutil.which)
    sys.exit(asyncio.run(compat.main()))
