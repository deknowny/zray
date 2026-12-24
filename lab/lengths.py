"""Lengths of the records of long uploads: lengths.py DIR. Counts those above 8 KB that went up; the last of a
connection is left out."""
import collections
import pathlib
import struct
import sys

RECORD, sums = struct.Struct("<HIBH"), collections.defaultdict(collections.Counter)
for path in sorted(pathlib.Path(sys.argv[1]).glob("*/*.records")):
    by_connection = collections.defaultdict(list)
    for number, _, is_up, size in RECORD.iter_unpack(path.read_bytes()):
        if is_up:
            by_connection[number].append(size)
    for sizes in by_connection.values():
        sums[path.parent.name, path.name.rsplit("-", 1)[0]].update(sizes[:-1])
assert sums, "no records"
for (kind, who), sizes in sorted(sums.items()):
    large = collections.Counter({size: count for size, count in sizes.items() if size > 8192})
    total = large.total()
    assert total > 1000, f"{kind} {who}: only {total} large records"
    common = ", ".join(f"{size}: {100 * count / total:.2f} %" for size, count in large.most_common(6))
    small = sum(count for size, count in sizes.items() if 200 < size <= 8192)
    print(f"{kind:12} {who:7} large {total:6}, lengths {len(large):4}, from {min(large)} to {max(large)}; {common}; "
          f"201..8192 bytes: {small}")
