"""Joins the repeats of the lab: median (smallest..largest) of every measured value.

    python3 -I lab/table.py result.jsonl...

"-" in place of a number: it did not happen before the end of waiting; "a/b" after a value counts
the repeats in which it did.
"""
import json
import statistics
import sys

SKIP = {"net", "bad", "good", "of", "bytes", "tries"}
ORDER = ["xray", "shoes", "zray-bare", "zray", "zray-12"]


def leaves(value, path=()):
    if isinstance(value, dict):
        for key, inner in value.items():
            if key == "net":
                yield (*path, "handshakes"), inner.get("hello", 0)
            elif key not in SKIP:
                yield from leaves(inner, (*path, key))
    elif isinstance(value, list):
        yield path, max(value)
    else:
        yield path, value


def show(values):
    numbers = [float(v) for v in values if isinstance(v, (int, float))]
    words = sorted({str(v)[:70] for v in values if isinstance(v, str)})
    if not numbers:
        return ", ".join(words) or "-"
    text = f"{statistics.median(numbers):g}"
    if min(numbers) != max(numbers):
        text += f" ({min(numbers):g}..{max(numbers):g})"
    if len(numbers) < len(values):
        text += f" {len(numbers)}/{len(values)}"
    return text


table = {}
for name in sys.argv[1:]:
    with open(name, encoding="utf-8") as file:
        for line in file:
            if line.startswith('{"client"'):
                run = json.loads(line)
                for path, value in leaves(run["result"]):
                    table.setdefault((run["scenario"], *path), {}).setdefault(run["client"], []).append(value)
clients = [name for name in ORDER if any(name in row for row in table.values())]
print("|".join(["what", *clients]))
for path, row in sorted(table.items()):
    print("|".join(["/".join(path), *(show(row[name]) if name in row else "" for name in clients)]))
