# zray

A proxy client in Rust: a server and a destination in, a reliable stream or datagrams out. Use it as
a library, or run the `zray` command with a local SOCKS5 port.

It speaks VLESS, Vision and REALITY, and works with [Xray](https://github.com/XTLS/Xray-core)
servers. It does not link Go.

Started as a Rust port of Xray-core. Some authors have read its source and the source of
[Hysteria](https://github.com/apernet/hysteria). Matches found so far were rewritten; files that still
descend from the port are marked and stay under MPL-2.0 until they are replaced. New code is written
from protocol descriptions and captured traffic.

**Status: in development.** The API changes, there is no release and no external audit.

## Quick start

Rust 1.88 or newer.

```sh
cargo build --release
target/release/zray run -c examples/socks_freedom.json      # SOCKS5 on 127.0.0.1:10808, direct
curl --socks5-hostname 127.0.0.1:10808 https://example.com/
```

The configuration is a subset of Xray's JSON: put a `vless` outbound in place of `freedom` to go
through a server. A setting that would change where traffic goes and is not supported is an error,
not silently ignored. `zray run -test -c FILE` only checks the file.

## What works

| Part | State |
| --- | --- |
| VLESS over TCP, UDP over XUDP | client; server side for tests |
| Mux | server side for tests only |
| Vision flow | client; server side for tests |
| REALITY | client with a Chrome or Safari ClientHello; server side for tests |
| SOCKS5 inbound | TCP; UDP one datagram at a time, too slow for calls |
| Browser TLS 1.3 client | separate crate, [`crates/browser-tls`](crates/browser-tls) |

## What it does not do

- No VPN: no TUN device, no system proxy, no graphical client.
- No routing by site or country, no GeoIP, no FakeDNS.
- Not a server for production: the server side exists to test the client.
- No connection deadline in `zray run` yet: with no way to the server, a connection waits for the
  system's timeout.

## What it is checked against

- Xray 26.11.9, official build with a pinned checksum. As the server: TCP, UDP and REALITY. As the
  client of our test server: TCP, UDP over XUDP, Mux and REALITY.
- `ci/netlab.py`: white lists of addresses and names, closed UDP, silence after 16 KB, delay, loss, a
  narrow link and an outage, made by the Linux kernel between network namespaces. Cases that do
  not work yet are printed as such.
- Parsers are fuzzed; TLS is checked against RFC 8448 and local servers.

```sh
BROWSER_TLS_OFFLINE=1 cargo test --workspace                              # no network
XRAY_BIN=/path/to/xray cargo test --test compat -- --ignored              # with Xray
sudo python3 ci/netlab.py --zray target/release/zray --xray /path/to/xray  # Linux
```

## Other projects

All of these are more mature and cover more protocols than zray does today:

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

[MIT](LICENSE-MIT), except for the files listed in [NOTICE](NOTICE). Those are under
[MPL-2.0](LICENSE-MPL-2.0), and the REALITY files among them also under [BSD-3-Clause](LICENSE-BSD-3-Clause).
