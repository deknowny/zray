"""Every scenario of one client, REPEATS times.

    python3 -I lab/repeat.py xray|shoes|zray|zray-bare [scenario...]

What measures speed and memory runs alone. The rest mostly waits: PROCESSES labs at once, each a
process of its own. One process for all of them is too slow and spoils the times.
"""
import os
import subprocess
import sys

LAB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bench.py")
ALONE = ["clean", "media", "burst", "speed"]
WAITING = ["ban", "freeze", "freeze_spare", "hello", "session", "call", "switch", "wake", "warm", "dead"]
client, repeats = sys.argv[1], int(os.environ.get("REPEATS", "10"))
if sys.argv[2:]:
    ALONE, WAITING = ([name for name in names if name in sys.argv[2:]] for names in (ALONE, WAITING))
FIRST = int(os.environ.get("SLOTS", "0"))  # of the port ranges: another repeat.py may run beside
processes = min(repeats, int(os.environ.get("PROCESSES", "5")))


def start(names, count, slot=0):
    return subprocess.Popen([sys.executable, "-I", LAB, client, *names],
                            env={**os.environ, "REPEATS": str(count), "SLOT": str(slot)})


if ALONE and not os.environ.get("ONLY_WAITING"):
    start(ALONE, repeats).wait()
labs = [start(WAITING, repeats // processes + (index < repeats % processes), FIRST + index) for index in range(processes if WAITING else 0)]
sys.exit(any([lab.wait() for lab in labs]))
