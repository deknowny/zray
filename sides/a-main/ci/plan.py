"""Which jobs of ci.yml a run needs, as lines for GITHUB_OUTPUT.

Everything, unless LIGHT is `true`: then only what a line `with: ...` in MESSAGE names.
"""

import json
import os
import re
import sys

SYSTEMS = {"arm": "ubuntu-24.04-arm", "macos": "macos-latest", "windows": "windows-latest"}
PROGRAMS = ["xray", "sing-box", "shoes", "hysteria", "hysteria1", "anytls", "tuic-server", "itself"]
OTHERS = ["mobile", "networks", "fuzz"]


def plan(light, message, private):
    known = [*SYSTEMS, *PROGRAMS, *OTHERS]
    parts = known
    if light:
        parts = [word for line in re.findall(r"(?m)^with:(.*)$", message) for word in line.split()]
        if unknown := [word for word in parts if word not in [*known, "all"]]:
            sys.exit(f"unknown parts: {len(unknown)}; known are {' '.join(known)} all")
        if "all" in parts:
            parts = known
    everything = set(parts) == set(known)
    if private:  # minutes of these cost ten times and twice as much
        parts = [part for part in parts if part not in ("macos", "windows")]
    return {
        "systems": json.dumps(["ubuntu-latest", *(name for part, name in SYSTEMS.items() if part in parts)]),
        "programs": json.dumps([part for part in PROGRAMS if part in parts]),
        "parts": f" {' '.join(parts)} ",
        "everything": str(everything).lower(),
    }


if __name__ == "__main__":
    for name, value in plan(
        os.environ.get("LIGHT") == "true", os.environ.get("MESSAGE", ""), os.environ.get("PRIVATE") == "true"
    ).items():
        print(f"{name}={value}")
