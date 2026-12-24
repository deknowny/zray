"""silent.py WHOLE SHORT: the silent target test of three builds in turns, on one machine. One log each."""
import os, subprocess, sys, time
whole, short = map(int, sys.argv[1:])
names = ["mutant", "batch"]
os.makedirs("logs", exist_ok=True)
for turn in range(whole + short):
    pause = "60" if turn < whole else "8"
    for i in range(2):
        name = names[(turn + i) % 2]
        began = time.time()
        done = subprocess.run([f"./test-{name}", "--ignored", "--nocapture", "--exact", "every_transport_uploads_to_a_silent_target"],
                              env={**os.environ, "PAUSE": pause}, capture_output=True, text=True, errors="replace", timeout=300)
        with open(f"logs/{turn:02}-{pause}-{name}.log", "w") as file:
            file.write(done.stdout + "\n==== stderr\n" + done.stderr[-20000:])
        cut = [line[:150] for line in done.stdout.splitlines() if "xhttp packet-up" in line and ": slow (" in line and "slow (2000000" not in line]
        print(turn, pause, name, done.returncode, f"{time.time() - began:.0f} s", cut, flush=True)
