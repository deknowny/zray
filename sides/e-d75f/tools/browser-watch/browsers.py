"""Starts the browsers installed on this machine as a person would and captures their hellos.

  python3 browsers.py OUT chrome|edge|firefox|safari...

The addresses are example names that lead to capture.py on this machine; nothing leaves it.
Safari needs the names in /etc/hosts (browsers.py --hosts prints them).
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
NAMES = ["a.example", "www.example", "static-7.example", "longer-name.cdn.assets.example"]
URLS = [f"https://{name}:9443/" for name in NAMES]
PROGRAMS = [os.environ.get(name, "") for name in ("ProgramFiles", "ProgramFiles(x86)")]
PATHS = {
    "chrome": ["google-chrome", *(f"{root}\\Google\\Chrome\\Application\\chrome.exe" for root in PROGRAMS)],
    "edge": ["microsoft-edge", *(f"{root}\\Microsoft\\Edge\\Application\\msedge.exe" for root in PROGRAMS)],
    "firefox": ["firefox", *(f"{root}\\Mozilla Firefox\\firefox.exe" for root in PROGRAMS)],
}
DEBUGGING = 9777
SAFARI = "/Applications/Safari.app"


def find(browser):
    for path in PATHS[browser]:
        found = shutil.which(path) or (path if os.path.isfile(path) else None)
        if found:
            return found
    raise SystemExit(f"{browser} is not installed")


def output(*command):
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout.strip()


def version(browser, program):
    if os.name == "nt":
        script = "(Get-Item -LiteralPath $env:PROGRAM).VersionInfo.ProductVersion"
        found = subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True,
                               check=True, env={**os.environ, "PROGRAM": program}).stdout.strip()
        return f"{browser} {found}, Windows"
    return f"{output(program, '--version')}, Linux"


def start(browser, program, profile):
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if browser == "firefox":
        preferences = f'user_pref("network.dns.localDomains", "{",".join(NAMES)}");\n'
        pathlib.Path(profile, "user.js").write_text(preferences)
        return subprocess.Popen([program, "-headless", "-no-remote", "-profile", profile, *URLS], **quiet)
    return subprocess.Popen([program, "--headless=new", f"--user-data-dir={profile}", "--no-first-run",
                             "--no-default-browser-check", "--no-sandbox", f"--remote-debugging-port={DEBUGGING}",
                             "--host-resolver-rules=MAP *.example 127.0.0.1", "about:blank"], **quiet)


def open_pages():
    """Headless Chromium takes one address from the command line, the others through DevTools."""
    for url in URLS:
        request = urllib.request.Request(f"http://127.0.0.1:{DEBUGGING}/json/new?{url}", method="PUT")
        for attempt in range(40):
            try:
                urllib.request.urlopen(request, timeout=5).close()
                break
            except OSError:
                if attempt == 39:
                    raise
                time.sleep(0.25)


def capture(browser, out):
    directory = out / browser
    server = subprocess.Popen([sys.executable, HERE / "capture.py", "20", directory], stdout=subprocess.PIPE, text=True)
    if server.stdout.readline().strip() != "ready":
        raise SystemExit("the capture server did not start")
    if browser == "safari":
        found = output("defaults", "read", f"{SAFARI}/Contents/Info", "CFBundleShortVersionString")
        name = f"Safari {found}, macOS {output('sw_vers', '-productVersion')}"
        for url in URLS:
            subprocess.run(["open", "-a", SAFARI, url], check=True)
            time.sleep(1)
        server.wait()
    else:
        program = find(browser)
        name = version(browser, program)
        process = start(browser, program, tempfile.mkdtemp())
        if browser != "firefox":
            open_pages()
        server.wait()
        process.kill()
        process.wait()
    (directory / "version.txt").write_text(name + "\n")
    print(name, len(list(directory.glob("hello-*.bin"))), "hellos", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "--hosts":
        print("127.0.0.1", *NAMES)
    else:
        for each in sys.argv[2:]:
            capture(each, pathlib.Path(sys.argv[1]).resolve())
