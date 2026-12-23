"""Captures the system WebView and Chromium in a running Android emulator.

  python3 android.py OUT

Emulator images carry an old WebView and the store needs an account, so this takes Chromium's own
Android build of the code the current stable WebView was branched from, and makes it the system
WebView. The emulator must run an AOSP ("default") x86_64 image, which lets adb be root and accepts
that package. Addresses are example names that lead to capture.py on this machine.
"""
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile

from browsers import HERE, NAMES

SDK = pathlib.Path(os.environ["ANDROID_HOME"])
MORE = ["hrr.example", "cookie.example", "tls12.example", "tls13.example"]
URLS = [
    *(f"https://{name}:9443/" for name in NAMES),
    "https://hrr.example:9444/", "https://cookie.example:9447/", "https://tls12.example:9446/",
    *(f"https://tls13.example:9445/{number}" for number in range(4)),
    *(f"https://{name}:9443/again" for name in NAMES),
]
WEBVIEW, CHROMIUM, APP = "com.android.webview", "org.chromium.chrome", "example.capture"
RELEASES = "https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=Webview&num=1"
SNAPSHOTS = "https://commondatastorage.googleapis.com/chromium-browser-snapshots"


def fetch(url):
    return urllib.request.urlopen(url, timeout=60)


def chromium(directory):
    """Downloads the last build before the stable release's branch point."""
    release = json.load(fetch(RELEASES))[0]
    position = release["chromium_main_branch_position"]
    listing = fetch(f"{SNAPSHOTS}?prefix=AndroidDesktop_x64/&delimiter=/&marker=AndroidDesktop_x64/{position - 1000}/")
    builds = [int(each) for each in re.findall(r"<Prefix>AndroidDesktop_x64/(\d+)/</Prefix>", listing.read().decode())]
    build = max(each for each in builds if each <= position)
    print(f"stable WebView {release['version']}, branched at {position}; Chromium build {build}", flush=True)
    archive = pathlib.Path(directory, "chromium.zip")
    with fetch(f"{SNAPSHOTS}/AndroidDesktop_x64/{build}/chrome-android-desktop.zip") as source, archive.open("wb") as file:
        while chunk := source.read(1 << 20):
            file.write(chunk)
    with zipfile.ZipFile(archive) as packed:
        for name in ("SystemWebView.apk", "ChromePublic.apk"):
            pathlib.Path(directory, name).write_bytes(packed.read(f"chrome-android-desktop/apks/{name}"))
    archive.unlink()
    return release["version"], build


def adb(*arguments, check=True):
    done = subprocess.run(["adb", *arguments], capture_output=True, text=True, timeout=300)
    if check and done.returncode:
        raise SystemExit(f"adb {arguments}: {done.stdout}{done.stderr}")
    return (done.stdout + done.stderr).strip()


def shell(command, check=True):
    return adb("shell", command, check=check)


def newest(pattern):
    return max(SDK.glob(pattern), key=lambda path: [int(each) for each in re.findall(r"\d+", str(path.relative_to(SDK)))])


def build_app(directory):
    """The app in app/, which only opens addresses in the system WebView."""
    tools, platform = newest("build-tools/*.*.*"), newest("platforms/android-*/android.jar")

    def run(*command):
        subprocess.run([str(each) for each in command], check=True, cwd=directory)

    run(tools / "aapt2", "link", "-I", platform, "--manifest", HERE / "app/AndroidManifest.xml", "-o", "raw.apk")
    run("javac", "-source", "11", "-target", "11", "-classpath", platform, "-d", "classes", HERE / "app/Main.java")
    classes = pathlib.Path(directory, "classes").rglob("*.class")
    run(tools / "d8", "--min-api", "29", "--lib", platform, "--output", ".", *classes)
    run("zip", "-q", "raw.apk", "classes.dex")
    run(tools / "zipalign", "4", "raw.apk", "app.apk")
    run("keytool", "-genkeypair", "-keystore", "keys", "-storepass", "capture", "-alias", "key", "-keyalg", "RSA",
        "-dname", "CN=capture")
    run(tools / "apksigner", "sign", "--ks", "keys", "--ks-pass", "pass:capture", "app.apk")
    return os.path.join(directory, "app.apk")


def version(package):
    found = re.search(r"versionName=(\S+)", shell(f"dumpsys package {package}"))
    return found[1] if found else "none"


def mount(source, target):
    """Bind mounts for every process, not only for this shell."""
    shell(f"chcon -R u:object_r:system_file:s0 {source}; nsenter -t 1 -m -- mount -o bind {source} {target}")


def prepare(directory):
    adb("root", check=False)
    time.sleep(3)
    adb("wait-for-device")
    hosts = pathlib.Path(directory, "hosts")
    # One name a line: Android's resolver did not find the names of one long line.
    hosts.write_text("".join(f"127.0.0.1 {name}\n" for name in ["localhost", *NAMES, *MORE]))
    adb("push", str(hosts), "/data/local/tmp/hosts")
    shell("chmod 644 /data/local/tmp/hosts")
    mount("/data/local/tmp/hosts", "/system/etc/hosts")
    for name in NAMES + MORE:
        if "(127.0.0.1)" not in shell(f"ping -c1 -W1 {name}", check=False):
            raise SystemExit(f"Android does not resolve {name}")
    # The image's WebView has another signature, so it has to be gone before ours can come.
    old = shell(f"pm path {WEBVIEW}").removeprefix("package:").rsplit("/", 1)[0]
    print("image's WebView", version(WEBVIEW), old, flush=True)
    shell("mkdir -p /data/local/tmp/empty")
    mount("/data/local/tmp/empty", old)
    shell("stop; setprop sys.boot_completed 0; start")
    for _ in range(60):
        time.sleep(3)
        if shell("getprop sys.boot_completed", check=False) == "1":
            break
    else:
        raise SystemExit("Android did not come back")
    time.sleep(10)
    for name in ("SystemWebView.apk", "ChromePublic.apk"):
        print(name, adb("install", "-r", "-d", os.path.join(directory, name)), flush=True)
    print(shell(f"cmd webviewupdate set-webview-implementation {WEBVIEW}", check=False), flush=True)
    adb("install", "-r", build_app(directory))
    shell(f"am set-debug-app --persistent {CHROMIUM}")
    # Chromium's own builds switch experiments on that Google's builds do not have.
    usual = "--disable-field-trial-config"
    flags = f"{usual} --disable-fre --no-first-run --no-default-browser-check --ignore-certificate-errors"
    for file, line in (("webview-command-line", usual), ("chrome-command-line", flags)):
        shell(f"echo 'chrome {line}' > /data/local/tmp/{file}; chmod 644 /data/local/tmp/{file}")
    for package in (APP, CHROMIUM):
        shell(f"pm grant {package} android.permission.POST_NOTIFICATIONS", check=False)
    for port in range(9443, 9448):
        adb("reverse", f"tcp:{port}", f"tcp:{port}")


def webview():
    shell(f"am start -W -n {APP}/.Main --es urls '{','.join(URLS)}'")


def browser():
    for url in URLS:
        shell(f"am start -a android.intent.action.VIEW -d '{url}' -n {CHROMIUM}/com.google.android.apps.chrome.Main")
        time.sleep(2)


def capture(name, package, drive, out, origin):
    directory = out / name
    server = subprocess.Popen([sys.executable, HERE / "capture.py", "45", directory], stdout=subprocess.PIPE, text=True)
    if server.stdout.readline().strip() != "ready":
        raise SystemExit("the capture server did not start")
    drive()
    server.wait()
    with open(directory / "screen.png", "wb") as file:
        subprocess.run(["adb", "exec-out", "screencap", "-p"], stdout=file)
    text = f"{package} {version(package)}, {origin}"
    (directory / "version.txt").write_text(text + "\n")
    hellos = len(list(directory.glob("hello-*.bin")))
    print(text, hellos, "hellos", flush=True)
    if not hellos:
        raise SystemExit(f"{name}: no hello was captured")


def main():
    out = pathlib.Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as directory:
        stable, build = chromium(directory)
        prepare(directory)
    android = shell("getprop ro.build.version.release")
    origin = f"Chromium build {build} for stable {stable}, Android {android}"
    capture("webview", WEBVIEW, webview, out, origin)
    print(shell("logcat -d -s capture:I", check=False).splitlines()[-1:], flush=True)
    capture("chromium-android", CHROMIUM, browser, out, origin)


if __name__ == "__main__":
    main()
