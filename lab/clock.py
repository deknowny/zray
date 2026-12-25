"""Uploads of 100 MB in real time: base, the change (fix), and base once more (again, the same program), by turns. This is
one of the parts, 15 rounds of 60; the rules are for all of them together and were set before any number:
- slow is an upload that takes more than 1.25 times the median of base. Of fix none may be, or, where base or again
  has some, no more than the worse of the two;
- the median of fix is at most 3 % more than that of base;
- instructions of the client's thread for one upload: at most 2 % more, the median of three; not settled if those of one
  side differ by more than 1 %.
How the window, the losses and the pauses of the client went on is printed for every slow upload and for a usual one.
"""
import glob
import os
import statistics
import subprocess
import sys

SIDES, BYTES, PART = ["base", "fix", "again"], 100_000_000, int(os.environ["PART"])


def upload(side, *before, size=BYTES):
    done = subprocess.run([*before, f"programs/{side}", "--ignored", "--nocapture", "--test-threads=1", "an_upload_in_real_time"],
                          capture_output=True, text=True, timeout=900, env={**os.environ, "CLOCK_BYTES": str(size)})
    said = [line.split("CLOCK ")[1].split() for line in done.stdout.splitlines() if "CLOCK " in line]
    if done.returncode or len(said) != 1:
        sys.exit(f"{side}: {done.stdout[-2000:]}{done.stderr[-2000:]}")
    seen = [line.split("SEEN ")[1] for line in done.stdout.splitlines() if "SEEN " in line]
    return int(said[0][0]) / 1000, int(said[0][1]) / 1000, seen


for name, delay, rounds in (("no delay", None, 5), ("50 ms each way", "50ms", 15)):
    subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)
    if delay:
        subprocess.run(["sudo", "tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay", delay, "limit", "100000"], check=True)
    got = {side: [] for side in SIDES}
    for place in range(rounds):
        for side in SIDES if place % 2 == 0 else SIDES[::-1]:
            got[side].append(upload(side))
    usual = statistics.median(one[0] for one in got["base"])
    for side in SIDES:
        all_ = sorted(got[side], key=lambda one: one[0])
        print(f"RESULT {name}, {side}: slow {sum(one[0] > 1.25 * usual for one in all_)}, median {statistics.median(one[0] for one in all_):.0f} ms, processor {statistics.median(one[1] for one in all_):.0f} ms; all {[round(one[0]) for one in all_]}")
        for time, processor, seen in all_:
            print(f"  {time:.0f} and {processor:.0f} ms: {seen[-1]}")
        for time, _, seen in [all_[len(all_) // 2], *(one for one in all_ if one[0] > 1.25 * usual)]:
            print(f"  as it went, {time:.0f} ms:")
            print("\n".join(f"    {line}" for line in seen), flush=True)
    print(subprocess.run(["tc", "-s", "qdisc", "show", "dev", "lo"], capture_output=True, text=True).stdout)
    print(subprocess.run(["nstat", "-az", "UdpRcvbufErrors", "UdpSndbufErrors", "UdpInErrors"], capture_output=True, text=True).stdout, flush=True)

if PART != 1:
    sys.exit()
subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)
counted = {"base": [], "bare": []}
for place, side in enumerate(("base", "bare", "bare", "base", "base", "bare")):
    _, _, seen = upload(side, "valgrind", "--tool=callgrind", "--separate-threads=yes", f"--callgrind-out-file=grind.{place}")
    # One file for each thread: the client's, the server's, and the one that waits for the test.
    totals, client = {}, []
    for path in sorted(glob.glob(f"grind.{place}*")):
        lines = open(path, errors="replace").read().splitlines()
        totals[path] = sum(int(line.split()[1]) for line in lines if line.startswith("totals:"))
        if any(line.startswith("fn=") and "Plain" in line and "advance" in line for line in lines):
            client.append(path)
    print(f"instructions, {side}: {totals}, the client {client}; {seen[-1]}", flush=True)
    if len(client) != 1:
        sys.exit("which thread is the client's?")
    if not counted[side]:
        said = subprocess.run(["callgrind_annotate", "--auto=no", "--threshold=97", client[0]], capture_output=True, text=True).stdout
        print("\n".join(line[:220] for line in said.splitlines()[:70]), flush=True)
    counted[side].append(totals[client[0]])
middle = {side: statistics.median(all_) for side, all_ in counted.items()}
spread = {side: round((max(all_) / min(all_) - 1) * 100, 2) for side, all_ in counted.items()}
print(f"RESULT instructions of the client: {counted}, the change {(middle['bare'] / middle['base'] - 1) * 100:+.2f} %, at most +2 %; "
      f"spread in % {spread}{', NOT SETTLED' if max(spread.values()) > 1 else ''}")
