"""Runs one test again and again beside so many busy processes: how long after its last byte an answer ends."""
import collections, re, subprocess, sys, time

NAME = "client::transport::h2::simulated::an_answer_over_a_late_end_ends_in_time"
TEST = ["cargo", "test", "--locked", "-p", "zray", "--lib", "--", "--exact", NAME, "--nocapture"]
busy = [subprocess.Popen(["sh", "-c", "while :; do :; done"]) for _ in range(int(sys.argv[1]))]
took, until = collections.defaultdict(list), time.monotonic() + 240
rounds = failed = 0
try:
    while time.monotonic() < until and rounds < 12:
        begun = time.monotonic()
        done = subprocess.run(TEST, capture_output=True, text=True)
        rounds, failed = rounds + 1, failed + (done.returncode != 0)
        print("ROUND", rounds, "code", done.returncode, "took", round(time.monotonic() - begun, 1), flush=True)
        if done.returncode:
            print("\n".join((done.stdout + done.stderr).splitlines()[-16:])[:4000])
        for name, kind, value, unit, sent in re.findall(
            r"^WAIT (\S+), type=(\S+?): .*?Ok\(\(\)\), ([\d.]+)(m?s)\)\), the server took \d+ of (\d+)", done.stdout, re.M
        ):
            took[name, kind].append((round(float(value) / (1000 if unit == "ms" else 1), 2), int(sent) > 900_000))
finally:
    for process in busy:
        process.kill()
print("load", sys.argv[1], "rounds", rounds, "failed", failed)
for name, values in sorted(took.items()):
    print("ENDS", *name, len(values), sorted(value for value, _ in values), "all sent", sum(whole for _, whole in values))
sys.exit(failed > 0 or not took)
