#!/usr/bin/env python3
"""Downloads official releases into .tools/ and checks them against the SHA-256 written here.

    python3 ci/tools.py xray sing-box

Inside GitHub Actions the path of each program is also exported for later steps (XRAY_BIN, ...).
To update a program change its URL and both sums in one commit.
"""
import hashlib, io, os, pathlib, platform, sys, tarfile, time, urllib.request, zipfile

GH = "https://github.com/"
# name: {machine: (url, sha256 of the download, member of the archive or None)}
TOOLS = {
    "xray": {
        "x86_64": (GH + "XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip",
                   "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82", "xray"),
        "aarch64": (GH + "XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm64-v8a.zip",
                    "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be", "xray"),
    },
    "sing-box": {
        "x86_64": (GH + "SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-linux-amd64.tar.gz",
                   "735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef", "sing-box"),
        "aarch64": (GH + "SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-linux-arm64.tar.gz",
                    "93eb704158172adbc85b44670a3dc547db43efd4613a99400e84fdc079de7578", "sing-box"),
    },
    "hysteria": {
        "x86_64": (GH + "apernet/hysteria/releases/download/app/v2.14.1/hysteria-linux-amd64",
                   "365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115", None),
        "aarch64": (GH + "apernet/hysteria/releases/download/app/v2.14.1/hysteria-linux-arm64",
                    "01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18", None),
    },
    "hysteria1": {
        "x86_64": (GH + "HyNetworks/hysteria/releases/download/v1.3.5/hysteria-linux-amd64",
                   "41dc8bc3fff6fc1f031666eb294f10b481b80b66229d7c6aca88398d0fba839d", None),
        "aarch64": (GH + "HyNetworks/hysteria/releases/download/v1.3.5/hysteria-linux-arm64",
                    "702cd2f3f7bb1d00d463ece4547b6a80de85aa4f6fa8fd1dc7ebd87eb0e2c7b9", None),
    },
    "tuic-server": {
        "x86_64": (GH + "tuic-protocol/tuic/releases/download/tuic-server-1.0.0/tuic-server-1.0.0-x86_64-unknown-linux-gnu",
                   "7cd85d8857cef7990ce067d8b48595e6532f0440522529d796d3a8b2f29e7b9f", None),
        "aarch64": (GH + "tuic-protocol/tuic/releases/download/tuic-server-1.0.0/tuic-server-1.0.0-aarch64-unknown-linux-gnu",
                    "0403ba2a5f3e463f000b5db897baad9f5d077ef304e0f8d537334b6e4c324f4a", None),
    },
    "anytls": {
        "x86_64": (GH + "anytls/anytls-go/releases/download/v0.0.13/anytls_0.0.13_linux_amd64.zip",
                   "7e80fc099ea54a71110d256dd60648c47c63c70a3c499eb1f6d7aaa4edb7016f", "anytls-server"),
        "aarch64": (GH + "anytls/anytls-go/releases/download/v0.0.13/anytls_0.0.13_linux_arm64.zip",
                    "88cb762c3c8eb56b46a2d8d6feab9c0858655192143fc164874229499246a956", "anytls-server"),
    },
    "shoes": {
        "x86_64": (GH + "cfal/shoes/releases/download/v0.3.8/shoes-x86_64-unknown-linux-gnu.tar.gz",
                   "a964374ad1e6df2e15354ca9b239ee411560ed85b4a002e48877a00b5ce49128", "shoes"),
        "aarch64": (GH + "cfal/shoes/releases/download/v0.3.8/shoes-aarch64-unknown-linux-gnu.tar.gz",
                    "9b759aad2a0cb0d42c4b6b10b4ccaf94176ec506dbe029aa36d9f18882241960", "shoes"),
    },
    "gitleaks": {
        "x86_64": (GH + "gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
                   "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb", "gitleaks"),
        "aarch64": (GH + "gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz",
                    "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080", "gitleaks"),
    },
    "cargo-fuzz": {
        "x86_64": (GH + "rust-fuzz/cargo-fuzz/releases/download/0.13.2/cargo-fuzz-0.13.2-x86_64-unknown-linux-musl.tar.gz",
                   "b5b704018b63e0f151c17a057ac53b5111e1db545d1b9f72fee79f08a545931c", "cargo-fuzz"),
    },
}


def download(url):
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                return response.read()
        except OSError as error:
            if attempt == 3:
                raise
            print(f"retry after {error}", file=sys.stderr)
            time.sleep(2 ** attempt)


def member(data, url, name):
    if url.endswith(".zip"):
        return zipfile.ZipFile(io.BytesIO(data)).read(name)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for item in archive:
            if item.isfile() and item.name.rsplit("/", 1)[-1] == name:
                return archive.extractfile(item).read()
    raise SystemExit(f"{name} is not in {url}")


def main():
    root = pathlib.Path(__file__).resolve().parent.parent / ".tools"
    root.mkdir(exist_ok=True)
    for name in sys.argv[1:]:
        url, expected, inner = TOOLS[name][platform.machine().replace("arm64", "aarch64")]
        data = download(url)
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected:
            raise SystemExit(f"{name}: SHA-256 is {actual}, expected {expected}")
        path = root / name
        path.write_bytes(member(data, url, inner) if inner else data)
        path.chmod(0o755)
        print(f"{name}: {url} ok")
        if "GITHUB_ENV" in os.environ:
            with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
                env.write(f"{name.upper().replace('-', '_')}_BIN={path}\n")


main()
