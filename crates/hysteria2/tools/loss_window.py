#!/usr/bin/env python3
"""How long the controller should look back when it judges losses.

Losses come in bursts (Gilbert model) and their mean jumps between two levels. A short window
follows the bursts, a long one the past. Prints the mean error of the estimate, in percent of
the rate, for windows of different length. Usage: python3 -I loss_window.py
"""
import random

STEP = 0.05  # seconds
WINDOWS = [0.5, 1, 1.5, 2, 3, 4, 5, 7, 10]


def losses(packets, seconds, seed):
    """Delivered and lost packets per step, and the true mean of the moment."""
    rng = random.Random(seed)
    bad = False
    out = []
    for step in range(int(seconds / STEP)):
        mean = 0.02 if int(step * STEP / 15) % 2 == 0 else 0.15
        # In the bad state half is lost; a burst lasts 8 packets on average.
        leave, share = 1 / 8, mean / 0.5
        enter = leave * share / (1 - share)
        lost = 0
        for _ in range(packets):
            bad = rng.random() < (1 - leave if bad else enter)
            lost += bad and rng.random() < 0.5
        out.append((packets - lost, lost, mean))
    return out


def error(trace, window):
    size, total, count = int(window / STEP), 0.0, 0
    for end in range(size, len(trace)):
        part = trace[end - size:end]
        lost = sum(item[1] for item in part)
        estimate = lost / (lost + sum(item[0] for item in part))
        total += abs(1 / (1 - estimate) - 1 / (1 - trace[end][2]))
        count += 1
    return 100 * total / count


for name, packets in (("1 Mbit/s", 5), ("5 Mbit/s", 21), ("20 Mbit/s", 83)):
    traces = [losses(packets, 120, seed) for seed in range(6)]
    row = [sum(error(trace, window) for trace in traces) / len(traces) for window in WINDOWS]
    print(name.rjust(10), "  ".join(f"{w} s: {e:.2f}" for w, e in zip(WINDOWS, row)))
