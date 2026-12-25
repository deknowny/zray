"""Compares captured hellos of a browser with the fixtures its profile is tested against.

  python3 -I compare.py CAPTURES [REPORTS]

CAPTURES has a directory per browser (chrome, edge, ...) with hello-N.bin files and version.txt.
Only what a browser keeps from one connection to the next is compared: random values, keys,
GREASE numbers, the server name and, for browsers that shuffle them, the order of extensions are
left out. Writes REPORTS/<browser>.md for every browser that differs. Exit code: 0 all the same,
1 some differ, 2 nothing was captured for a browser.
"""
import collections
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "crates/browser-tls/tests/fixtures"
# Browser: its fixtures, whether the order of extensions is fixed.
BROWSERS = {
    "chrome": ("chrome159", False),
    "edge": ("edge159", False),
    "firefox": ("firefox162", True),
    "safari": ("safari273", True),
    # Chromium's own build, unlike Google's, sends no ECH GREASE.
    "webview": ("chromium-webview160", False),
    "chromium-android": ("chrome159", False),
}
NAMES = {
    0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats",
    13: "signature_algorithms", 16: "alpn", 18: "signed_certificate_timestamp", 21: "padding",
    23: "extended_master_secret", 27: "compress_certificate", 28: "record_size_limit",
    34: "delegated_credentials", 35: "session_ticket", 41: "pre_shared_key",
    43: "supported_versions", 45: "psk_key_exchange_modes", 51: "key_share",
    0x44CD: "application_settings", 0xCA34: "trust_anchors", 0xFE0D: "encrypted_client_hello",
    0xFF01: "renegotiation_info",
}


def u16(data, at):
    return int.from_bytes(data[at:at + 2], "big")


def number(value):
    grease = value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF
    return "GREASE" if grease else f"{value:04x}"


def numbers(data):
    return " ".join(number(u16(data, at)) for at in range(0, len(data), 2))


def describe(kind, data):
    if kind == 0:
        return "a name"
    if kind in (10, 13, 34):
        return numbers(data[2:])
    if kind == 43:
        return numbers(data[1:])
    if kind == 21:
        return "zeros"
    if kind == 51:
        shares, at = [], 2
        while at < len(data):
            size = u16(data, at + 2)
            shares.append(f"{number(u16(data, at))}:{size}")
            at += 4 + size
        return " ".join(shares)
    if kind == 0xFE0D:
        # The AEAD, the config ID and the length of the payload change with every connection.
        return f"type {data[0]}, kdf {data[1:3].hex()}, enc {u16(data, 6)}"
    return data.hex() or "empty"


def structure(record, ordered):
    """What stays the same in every hello of a browser, as lines; None for a resumption."""
    body = record[9:]
    at = 34
    lines = {"session ID": str(body[at])}
    at += 1 + body[at]
    size = u16(body, at)
    lines["cipher suites"] = numbers(body[at + 2:at + 2 + size])
    at += 2 + size
    lines["compression"] = body[at + 1:at + 1 + body[at]].hex()
    at += 1 + body[at]
    end, at, order, grease = at + 2 + u16(body, at), at + 2, [], 0
    while at < end:
        kind, size = u16(body, at), u16(body, at + 2)
        data = body[at + 4:at + 4 + size]
        at += 4 + size
        name = NAMES.get(kind, number(kind))
        if kind == 41:
            return None
        if name == "GREASE":
            grease += 1
            name = f"GREASE {grease}"
        order.append(name)
        lines[f"extension {name}"] = describe(kind, data)
    if ordered:
        lines["order"] = ", ".join(order)
    return tuple(sorted(lines.items()))


def hellos(directory, ordered):
    """Structures of the first hellos in a directory, the earliest first."""
    files = sorted(directory.glob("hello-*.bin"), key=lambda file: int(re.search(r"\d+", file.stem)[0]))
    found = [structure(file.read_bytes(), ordered) for file in files]
    return [each for each in found if each]


def difference(known, seen):
    known, seen = dict(known), dict(seen)
    lines = []
    for name in sorted(known.keys() | seen.keys()):
        if known.get(name) != seen.get(name):
            lines += [f"- {name}: {known.get(name, 'absent')}", f"+ {name}: {seen.get(name, 'absent')}"]
    return lines


def check(browser, directory):
    """The report on a browser: None when nothing changed."""
    fixtures, ordered = BROWSERS[browser]
    known = set(hellos(FIXTURES / fixtures, ordered))
    seen = hellos(directory, ordered)
    if not seen:
        raise LookupError(f"{browser}: no hello was captured")
    # Browsers change the hello of a retry after failures, so the first one decides.
    if seen[0] in known:
        return None
    nearest = min((difference(each, seen[0]) for each in known), key=len)
    same = collections.Counter(seen)[seen[0]]
    return "\n".join([
        f"The first hello differs from `{fixtures}` ({same} of {len(seen)} captured hellos look like it).",
        "", "```diff", *nearest, "```", "",
        "`-` is the fixture the profile is tested against, `+` is the browser.",
    ])


def main():
    captures = pathlib.Path(sys.argv[1])
    reports = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else None
    code = 0
    for browser in BROWSERS:
        directory = captures / browser
        if not directory.is_dir():
            continue
        version = directory / "version.txt"
        version = version.read_text().strip() if version.exists() else "unknown version"
        try:
            report = check(browser, directory)
        except LookupError as error:
            print(error)
            code = 2
            continue
        print(f"{browser} ({version}): {'differs' if report else 'as the profile'}")
        if report:
            print(report)
            code = code or 1
            if reports:
                reports.mkdir(parents=True, exist_ok=True)
                (reports / f"{browser}.md").write_text(f"Seen in {version}.\n\n{report}\n")
    sys.exit(code)


if __name__ == "__main__":
    main()
