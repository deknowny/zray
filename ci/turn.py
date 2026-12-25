"""One turn of the race. An error the server gave no cause for, or a silent loss, ends the stand at once."""
import re
import sys
from collections import Counter

RESET = "the server reset the HTTP/2 stream"
name, path = sys.argv[1:]
text = open(path).read()
[(race, errors, reset)] = re.findall(r"(RACE errors (\d+) of \d+, the server took \d+ and reset (\d+))", text)
print(name, race)
lost = Counter(re.findall(r"LOST .*", text))
for line, count in lost.most_common(40):
    print(name, count, line)
print(name, "LOST in all:", sum(lost.values()))
wrong = [line for line in lost if re.search(r"(skipped|left|unsent|late) true", line)]
wrong += [line for line in lost for why in re.findall(r'(?:before|refusal) Some\("([^"]*)', line) if RESET not in why]
if errors != reset:
    wrong.append(race)
if wrong or int(errors) > 0 and not lost:
    sys.exit(f"WRONG {name}: {wrong[:5]}")
