#!/usr/bin/env python3
"""Refuses private data in everything reachable from a commit, not only in its current files.

    python3 -I ci/check-public.py [COMMIT]     (HEAD by default)

Looks for keys, tokens, home directories and unexpected e-mail addresses in all file versions, file
names and commit messages, and in the pull request's title, text and branch name. `PRIVATE_NAMES` is
a regular expression with names that must not appear; it is a secret, so a match is reported by its
place only, never by its text. With `PRIVATE_NAMES_REQUIRED=true` a missing expression is an error.
"""
import json, os, re, subprocess, sys

EMAIL = re.compile(rb"[\w.+-]{1,64}@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}")
KNOWN_EMAILS = {b"user@example.com", b"noreply@anthropic.com", b"noreply@github.com", b"git@github.com"}
NOREPLY = "@users.noreply.github.com"
# Names nobody can own (RFC 2606): `user@server.example` in a test link is no address.
RESERVED = re.compile(rb"[@.](example|test|invalid|example\.(com|net|org))$", re.IGNORECASE)
RULES = {
    "private key": re.compile(rb"BEGIN [A-Z ]*PRIVATE KEY"),
    "token": re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{20}|github_pat_[A-Za-z0-9]|\bAKIA[0-9A-Z]{16}|\b\d{8,10}:AA[\w-]{30}"),
    "home directory": re.compile(rb"/Users/[\w.-]+|/home/(?!runner\b)[\w.-]+/"),
}


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


def blobs(ids):
    """Contents of many blobs from one git process instead of one process each."""
    out = subprocess.run(["git", "cat-file", "--batch"], input=b"\n".join(ids) + b"\n", capture_output=True, check=True).stdout
    at = 0
    for _ in ids:
        end = out.index(b"\n", at)
        size = int(out[at:end].split()[2])
        yield out[end + 1:end + 1 + size]
        at = end + 1 + size + 1


def texts(tip):
    """(place, content) of everything a visitor can read."""
    seen = {}
    for commit in git("rev-list", tip).decode().split():
        yield f"message of {commit[:12]}", git("show", "-s", "--format=%B", commit)
        for entry in git("ls-tree", "-rz", commit).split(b"\0"):
            if entry:
                meta, path = entry.split(b"\t", 1)
                _, kind, blob = meta.split()
                if kind == b"blob":
                    seen.setdefault((blob, path), commit[:12])
    for ((_, path), commit), content in zip(seen.items(), blobs([blob for blob, _ in seen])):
        yield f"a file name in {commit}", path
        yield f"{path.decode(errors='replace')} in {commit}", content
    if event := os.environ.get("GITHUB_EVENT_PATH"):
        with open(event, encoding="utf-8") as handle:
            pull = json.load(handle).get("pull_request") or {}
        for field, value in (("title", pull.get("title")), ("text", pull.get("body")),
                             ("branch name", (pull.get("head") or {}).get("ref"))):
            yield f"{field} of the pull request", (value or "").encode()


def emails(line):
    # Only around each `@`: vector files have lines of many kilobytes.
    for at in re.finditer(b"@", line):
        for found in EMAIL.findall(line[max(0, at.start() - 64):at.start() + 128]):
            if found not in KNOWN_EMAILS and not RESERVED.search(found) and not found.endswith(NOREPLY.encode()):
                yield found


def main():
    tip = sys.argv[1] if len(sys.argv) > 1 else "HEAD"
    rules = dict(RULES)
    names = os.environ.get("PRIVATE_NAMES", "").strip()
    if names:
        rules["private name"] = re.compile(names.encode(), re.IGNORECASE)
    elif os.environ.get("PRIVATE_NAMES_REQUIRED") == "true":
        sys.exit("PRIVATE_NAMES is not set")
    else:
        print("PRIVATE_NAMES is not available here: names are not checked")
    problems, count = [], 0
    for place, content in texts(tip):
        count += 1
        for number, line in enumerate(content.split(b"\n"), 1):
            problems += [f"{kind}: {place}, line {number}" for kind, rule in rules.items() if rule.search(line)]
            if b"@" in line:
                problems += [f"e-mail address: {place}, line {number}" for _ in emails(line)]
    if names:
        # Our own commits; a contributor may sign with any address.
        for line in git("log", "--format=%h %ae %ce", tip).decode().splitlines():
            commit, *addresses = line.split(" ")
            if any(not a.endswith(NOREPLY) and a != "noreply@github.com" for a in addresses):
                problems.append(f"author or committer address: {commit}")
    # Matches in a file name would show the name, so places are printed without private names.
    for problem in sorted(set(problems)):
        print(re.sub(names, "***", problem, flags=re.IGNORECASE) if names else problem)
    if problems:
        sys.exit("Private data found. Remove it from the branch's history, not only from its last commit.")
    print(f"{count} texts checked, nothing private")


if __name__ == "__main__":
    main()
