# zray

A proxy client in Rust: a server and a destination in, a reliable stream or datagrams out. Use it as
a library, or run the `zray` command with a local SOCKS5 port.

It speaks VLESS with Vision and REALITY, Shadowsocks, Trojan, VMess, AnyTLS, Hysteria 1 and 2 and TUIC,
and works with [Xray](https://github.com/XTLS/Xray-core), sing-box, shoes, AnyTLS, Hysteria and TUIC
servers. It does not link Go.

Started as a Rust port of Xray-core. Some authors have read its source and the source of Hysteria.
The ported files have been replaced, and matches found in a comparison with the originals were
rewritten. New code is written from protocol descriptions and captured traffic, with official builds
of other programs run as black boxes in tests. [NOTICE](NOTICE) has the history.

**Status: in development.** The API changes, there is no release and no external audit.

## Quick start

Rust 1.88 or newer.

```sh
git clone https://github.com/deknowny/zray
cd zray
cargo build --release
target/release/zray check links.txt        # which links work, one JSON line per link
target/release/zray run -links links.txt   # SOCKS5 and HTTP on 127.0.0.1:1080 through the first that answers
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

`links.txt` holds share links, one per line, or a base64 subscription. `run` starts with the first of them, and
`zray` has to understand that one. Later links it cannot use are left out; `-index N` uses that one only. A setting
that would change where traffic goes and is not supported is an error, not silently ignored.

On Linux with glibc `MALLOC_ARENA_MAX=1` is a choice with a price: after thousands of WebSocket connections the
process keeps 12 MB instead of 16, but eight busy streams are 15 to 20 % slower and cost 27 to 30 % more processor time.

## What works

As a client, from a share link:

| Part | State |
| --- | --- |
| VLESS | TCP, UDP over XUDP, Vision, the `mlkem768x25519plus` encryption |
| Shadowsocks, Trojan, VMess | TCP and UDP |
| AnyTLS | TCP and UDP, sessions used again, the server's padding scheme |
| Hysteria 2 | TCP and UDP, port hopping, Salamander, Brutal; its own QUIC client on quinn-proto |
| Hysteria 1 | TCP and UDP, port hopping, XPlus, Brutal; not `faketcp` and `wechat-video` |
| TUIC v5 | TCP; UDP as datagrams or streams; Cubic, NewReno or BBR |
| Transports | raw, WebSocket, HTTPUpgrade, gRPC, HTTP/2, XHTTP over HTTP/2 and HTTP/3 |
| TLS and REALITY | with a browser's ClientHello, see [`crates/browser-tls`](crates/browser-tls) |

## What it does not do

- No VPN: no TUN device, no system proxy, no graphical client.
- No routing by site or country, no GeoIP, no FakeDNS.
- Not a server.
- Not supported, and refused by name, among others: XHTTP over HTTP/1.1 and its `downloadSettings`, ECH from a link,
  plugins of Shadowsocks, any name but `Host` in the parameter `headers` (the `extra` of XHTTP takes others), every
  `fm` mask but `fragment`, and Vision over anything but raw TLS or REALITY, unless the encryption of VLESS is on.
- With the flow `xtls-rprx-vision` no UDP to port 443, so browsers use TCP there; `xtls-rprx-vision-udp443` allows it.
- No JSON configuration files.
- It does not repeat requests: one that was lost with its connection is the application's to send again. Only a piece
  of an XHTTP upload that the server itself says it did nothing with goes out once more.
- No ordinary end without an answer where the server does not say if the target was reached: over VLESS,
  Shadowsocks, Trojan and TUIC an upload that nobody answers ends with an error, even if it arrived.

## What it is checked against

CI runs official builds with pinned checksums on the same machine:

- Xray, sing-box and shoes: the protocols and transports each of them has, with traffic both ways,
  half-close, UDP, many connections at once, and a wrong user or path. Hysteria: also losses, port
  hops and a change of network. [`docs/compat.md`](docs/compat.md) lists the
  servers, old releases among them, that a daily run tries.
- `ci/netlab.py`: white lists of addresses and names, closed UDP, silence after 16 KB, delay, loss, a
  narrow link, an outage and a change of address, made by the Linux kernel between network namespaces.
- Parsers are fuzzed; TLS is checked against recorded hellos of browsers and local servers, the first keys of
  QUIC against the examples of RFC 9001.

```sh
BROWSER_TLS_OFFLINE=1 cargo test --workspace                              # no network
XRAY_BIN=/path/to/xray cargo test --test client -- --ignored              # with Xray; needs openssl
sudo python3 ci/netlab.py --zray target/release/zray --xray /path/to/xray  # Linux
```

`ci/netlab.py` wants a release build, `openssl`, `nft`, `iptables` and `tc`. With `--hysteria /path/to/hysteria` it
tries Hysteria too.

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

[MIT](LICENSE-MIT). A few files contain parts of RFCs; [NOTICE](NOTICE) has the list and their license.
