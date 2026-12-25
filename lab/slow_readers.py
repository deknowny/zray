"""What answers keep in memory that are read slowly or not at all: every case in a process of its own.

slow_readers.py TEST_BINARY WAY [TURNS]. A case is how they read, how many, and the age of the
connection in seconds. They run side by side, for they hardly work. The server's memory is not counted in the heap,
but it is in the process: for `quic`, whose server copies 16 MB for every answer, only the heap says something.
"""
import json, os, statistics, subprocess, sys

TEST = "client::transport::h2::simulated::slow_readers::what_a_slow_reader_holds"
SLOW = [f"{way} {case}" for way in sys.argv[2:3] for case in (
    "never 3", "never 12", "never 28", "never 12 70", "slow 12", "slow 28", "slow 12 70",
    "pause 0", "pause 2", "pause 3", "pause 3 70")]
BESIDE = 3 if sys.argv[2] == "quic" else 6


def start(case):
    command = [sys.argv[1], TEST, "--exact", "--ignored", "--nocapture"]
    return case, subprocess.Popen(command, env={**os.environ, "CASE": case}, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def finish(case, process, rows):
    output, _ = process.communicate(timeout=200)
    found = [line[5:] for line in output.splitlines() if line.startswith("HELD ")]
    if process.returncode or not found:
        print("BAD", case, output[-1500:], flush=True)
        return False
    for line in output.splitlines():
        if line.startswith(("HELD", "FAILED")):
            print(line, flush=True)
    rows.setdefault(case, []).append(json.loads(found[0]))
    return True


def main():
    turns = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    rows, good = {}, True
    for _ in range(turns):
        for at in range(0, len(SLOW), BESIDE):
            for case, process in [start(case) for case in SLOW[at:at + BESIDE]]:
                good &= finish(case, process, rows)
    print("\n| case | begun | most KiB | late KiB | after | process KiB | connections | read MB | beside: median ms, worst, failed, of them after 10 s, good since ms | grows |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for case, all_ in rows.items():
        middle = lambda name: statistics.median(one[name] for one in all_)
        print(f"| {case} | {middle('begun'):.0f} | {middle('most_kib'):.0f} | {middle('late_kib'):.0f} | {middle('after_kib'):.0f} | "
              f"{middle('rss_kib'):.0f} | {max(one['connections'] for one in all_)} | {middle('read_mb'):.0f} | "
              f"{middle('median_us') / 1000:.1f}, {max(one['worst_us'] for one in all_) / 1000:.0f}, "
              f"{sum(one['failed'] for one in all_)} of {sum(one['failed'] + one['beside'] for one in all_)}, "
              f"{sum(one['failed_late'] for one in all_)}, {[one['good_since_ms'] for one in all_]} | "
              f"{[one['grows'] for one in all_]} |")
    sys.exit(not good)


main()
