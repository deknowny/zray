# zray

A proxy client in Rust: a server and a destination in, a reliable stream or datagrams out. Use it as
a library, or run the `zray` command with a local SOCKS5 port.

It speaks VLESS with Vision and REALITY, Shadowsocks, Trojan, VMess and Hysteria 2, and works with
[Xray](https://github.com/XTLS/Xray-core), sing-box, shoes and Hysteria servers. The implementation is independent: written from protocol descriptions, RFCs and observed
traffic, with official builds of those programs run as black boxes in tests. It contains none of their code
and does not link Go.

**Status: in development.** The API changes, there is no release and no external audit.

## Quick start

Rust 1.88 or newer.

```sh
cargo build --release
target/release/zray run -c examples/socks_freedom.json      # SOCKS5 on 127.0.0.1:10808, direct
curl --socks5-hostname 127.0.0.1:10808 https://example.com/
```

With a file of share links, one per line or a base64 subscription:

```sh
target/release/zray check links.txt        # which links work, one JSON line per link
target/release/zray run -links links.txt   # SOCKS5 and HTTP on 127.0.0.1:1080 through the first one
```

`zray run -c` takes a subset of Xray's JSON: put a `vless` outbound in place of `freedom` to go
through a server. A setting that would change where traffic goes and is not supported is an error,
not silently ignored. `zray run -test -c FILE` only checks the file.

## What works

As a client, from a share link:

| Part | State |
| --- | --- |
| VLESS | TCP, UDP over XUDP, Vision, the `mlkem768x25519plus` encryption |
| Shadowsocks, Trojan, VMess | TCP and UDP |
| Hysteria 2 | TCP and UDP, port hopping, Salamander, Brutal; its own QUIC client on quinn-proto |
| Transports | raw, WebSocket, HTTPUpgrade, gRPC, HTTP/2, XHTTP over HTTP/2 |
| TLS and REALITY | with a browser's ClientHello, see [`crates/browser-tls`](crates/browser-tls) |

The JSON configuration covers less: VLESS with Vision and REALITY over raw TCP, and `freedom`. Its
SOCKS5 port carries UDP one datagram at a time, too slow for calls. Server sides exist only for tests.

## What it does not do

- No VPN: no TUN device, no system proxy, no graphical client.
- No routing by site or country, no GeoIP, no FakeDNS.
- Not a server for production: the server side exists to test the client.
- Not supported, and refused by name: TUIC, XHTTP over HTTP/1.1 and HTTP/3, REALITY's ML-DSA-65 check.
- No connection deadline in `zray run -c` yet: with no way to the server, a connection waits for the
  system's timeout.

## What it is checked against

CI runs official builds with pinned checksums on the same machine:

- Xray, sing-box and shoes: the protocols and transports each of them has, with traffic both ways,
  half-close, UDP, many connections at once, and a wrong user or path. Hysteria: also losses, port
  hops and a change of network. [`docs/compat.md`](docs/compat.md) lists older releases tried by hand.
- `ci/netlab.py`: white lists of addresses and names, closed UDP, silence after 16 KB, delay, loss, a
  narrow link and an outage, made by the Linux kernel between network namespaces. It uses the JSON
  configuration. Cases that do not work yet are printed as such.
- Parsers are fuzzed; TLS is checked against RFC 8448 and local servers.

```sh
BROWSER_TLS_OFFLINE=1 cargo test --workspace                              # no network
XRAY_BIN=/path/to/xray cargo test --test client -- --ignored              # with Xray
sudo python3 ci/netlab.py --zray target/release/zray --xray /path/to/xray  # Linux
```

## Other projects

All of these are more mature than zray:

- [Xray-core](https://github.com/XTLS/Xray-core) (Go), where VLESS, Vision and REALITY come from
- [sing-box](https://github.com/SagerNet/sing-box) (Go), a universal proxy platform
- [shoes](https://github.com/cfal/shoes) (Rust), a proxy server with many protocols
- [Hysteria](https://github.com/apernet/hysteria) (Go), a proxy over QUIC

Not affiliated with any of them. Their names are used here only for the protocols and programs zray
works with.

## Security

Report a vulnerability through GitHub's private vulnerability reporting on this repository.
Cryptography comes from [rock](https://github.com/deknowny/rock-crypto) and RustCrypto crates.

## License

[MIT](LICENSE).
