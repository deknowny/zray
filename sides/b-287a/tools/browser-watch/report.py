"""Opens an issue for every report of compare.py, or adds to the one that is open already.

  python3 -I report.py REPORTS        needs the gh program and GH_REPO, GH_TOKEN
"""
import json
import pathlib
import subprocess
import sys


def gh(*arguments):
    return subprocess.run(["gh", *arguments], capture_output=True, text=True, check=True).stdout


def main():
    opened = json.loads(gh("issue", "list", "--state", "open", "--limit", "200", "--json", "number,title,body,comments"))
    for file in sorted(pathlib.Path(sys.argv[1]).glob("*.md")):
        title = f"The ClientHello of {file.stem} changed"
        text = file.read_text().strip()
        known = next((issue for issue in opened if issue["title"] == title), None)
        if known is None:
            print(gh("issue", "create", "--title", title, "--body-file", str(file)).strip())
        elif text not in [known["body"].strip(), *(each["body"].strip() for each in known["comments"])]:
            print(gh("issue", "comment", str(known["number"]), "--body-file", str(file)).strip())


if __name__ == "__main__":
    main()
