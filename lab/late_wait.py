"""Runs one test again and again beside so many busy processes: how long its answers took, and what began a wait anew."""
import collections, re, subprocess, sys, time

NAME = "client::transport::h2::simulated::an_upload_over_a_late_end_outlives_its_application"
TEST = ["cargo", "test", "--locked", "-p", "zray", "--lib", "--", "--exact", NAME, "--nocapture"]
busy = [subprocess.Popen(["sh", "-c", "while :; do :; done"]) for _ in range(int(sys.argv[1]))]
took, until = collections.defaultdict(list), time.monotonic() + 200
rounds = failed = 0
try:
    while time.monotonic() < until and rounds < 5:
        begun = time.monotonic()
        done = subprocess.run(TEST, capture_output=True, text=True)
        rounds, failed = rounds + 1, failed + (done.returncode != 0)
        print("ROUND", rounds, "code", done.returncode, "took", round(time.monotonic() - begun, 1), flush=True)
        lines = done.stdout.splitlines()
        turns = [line for line in lines if line.startswith("TURN")]
        print("turns", len(turns))
        print("\n".join(turns[:25]))
        print("\n".join(line[:900] for line in lines if line.startswith("STORY")))
        waits = [line for line in lines if line.startswith("WAIT")]
        print("\n".join(line[:420] for line in waits if "Trojan" in line or "Shadowsocks" in line))
        if not waits:
            print("no answers:", "\n".join((done.stdout + done.stderr).splitlines()[-12:])[:2500])
        for name, seconds in re.findall(r"^WAIT (\S+), .*?Ok\(\(\)\), ([\d.]+m?s)\)\)", done.stdout, re.M):
            value = float(seconds.rstrip("ms")) / (1000 if seconds.endswith("ms") else 1)
            took[name].append(round(value, 2))
finally:
    for process in busy:
        process.kill()
print("load", sys.argv[1], "rounds", rounds, "failed", failed)
for name, values in sorted(took.items()):
    print("ANSWERS", name, len(values), sorted(values))
sys.exit(not took)
