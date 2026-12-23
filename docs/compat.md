# Which servers this client was tried against

`.github/workflows/servers.yml` runs `lab/compat.py` every night: releases of the servers people really
run (`lab/servers.json`: versions pinned by install scripts of panels, checked by SHA-256), this
client, and Xray 26.11.9 as the reference client on the same links. The full table
is in the summary of each run. By hand: `ZRAY=… XRAY=… python3 -I lab/compat.py`.

Steps: 3 MB both ways; our end closed first; UDP of 1 to 7000 bytes; 30 s of silence; the server
restarted under a running client; a wrong user; a wrong key. Other fingerprints go through the
first step only.

## VLESS, raw, REALITY (23.12.2026)

With and without Vision, fingerprints chrome, firefox, safari, android, edge, qq, random.

| server | used by | borrowed site: X25519 | borrowed site: X25519MLKEM768 |
|---|---|---|---|
| Xray 26.12.22 | Marzban (takes the latest) | all pass | all pass |
| Xray 26.11.9 | 3x-ui 3.12, x-ui 1.16 | all pass | all pass |
| Xray 26.9.30 | 3x-ui 3.9, x-ui 1.13 | all pass | all pass |
| Xray 26.7.28 | Remnawave node 3.0, 3x-ui 3.7 | all pass | all pass |
| Xray 26.2.6 | 3x-ui 2.8.11 | all pass | all pass |
| Xray 25.8.3 | Remnawave node 2.1 | all pass | all pass |
| Xray 25.1.1 | x-ui 1.8.9 | all pass | all pass; reference only with edge and qq |
| Xray 1.8.10 | 3x-ui 2.3 | all pass | all pass; reference only with edge and qq |
| sing-box 1.14.10 | s-ui 1.7 | all pass | all pass |
| sing-box 1.12.12 | close to s-ui 1.3 | all pass | all pass |
| mihomo 1.19.35 | its listeners | all pass | all pass |
| shoes 0.3.8 | | all pass | all pass |

`all pass` is about this client. With a site of the second kind chrome, firefox, safari, edge and qq
were tried, with Vision. The same links in both clients, where the two differ (3 MB both ways):

| server | borrowed site | fp | this client | Xray 26.11.9 |
|---|---|---|---|---|
| Xray 25.1.1, 1.8.10 | X25519MLKEM768 | chrome, firefox, safari | passes | refused |
| Xray 26.9.30, 26.11.9, 26.12.22 | both kinds | edge, qq | passes | refused |

With `android` there is nothing to compare: the reference sends no hello at all ("Current fingerprint
Android11 does not support TLS 1.3, REALITY handshake cannot establish"). This client sends the hello of
Android's WebView, which has TLS 1.3, and passes everywhere.

## Trojan, VLESS with Vision over TLS, VMess, Shadowsocks (23.12.2026)

Over plain TCP. Shadowsocks: aes-256-gcm, chacha20-ietf-poly1305 and 2022-blake3-aes-128-gcm with all
steps, aes-128-gcm with the first one. The servers above, each with all these kinds, and:

| server | kinds |
|---|---|
| v2ray-core 5.53.0, 4.45.2 | Trojan, VMess, Shadowsocks without 2022 |
| shadowsocks-rust 1.25.0, 1.15.3 | Shadowsocks |
| shadowsocks-libev (Ubuntu's package) | aes-256-gcm |
| trojan (Ubuntu's package), trojan-go 0.10.6 | Trojan |

3 MB both ways, 30 s of silence and a restart pass everywhere. What does not pass:

| server | link | step | this client | Xray 26.11.9 |
|---|---|---|---|---|
| Xray 1.8.10, 25.1.1, 25.8.3, 26.2.6, 26.7.28 | Shadowsocks 2022 | our end closed first | all bytes return, the end does not come in 8 s | passes (see below) |
| shoes 0.3.8 | Trojan, Shadowsocks | UDP | no answer | no answer |
| v2ray-core, both | all | UDP of 7000 bytes | lost or another answer | lost or another answer |
| shadowsocks-libev | aes-256-gcm | UDP of 7000 bytes | no answer | no answer |

UDP up to 1200 bytes passes on v2ray-core and shadowsocks-libev.

## What was learned


- **The client version matters.** Xray 26.7.28 refused every connection that claimed version 1.8.24
  and accepts 26.11.9 from the same client. Neighbouring versions accept both.
- **Old Xray and a site with ML-KEM.** When the hello offers X25519MLKEM768 and the borrowed site
  picks it, Xray 25.1.1 and 1.8.10 refuse the client; Xray's notes say support came in 25.5.16. A
  hello without that group passes. This client tries one after `reality_rejected`, which costs a
  second handshake and needs a budget of more than one (`client::HANDSHAKES`).
- **New Xray and a hello without ML-KEM.** From 26.9.30 on the reference's own edge and qq are
  refused. Ours pass because for these names we send Chrome's hello, not a real Edge's or QQ's.
- **Some servers drop the answer when told of our end at once.** shadowsocks-libev, trojan and
  sometimes trojan-go lost part or all of 100 000 bytes when this client passed the application's
  half-close on within milliseconds. Now, with Trojan and Shadowsocks, it does so after 2 s of silence
  in the answer, and five runs of five on each of the three return everything (`lab/closing.py`). The
  reference as a client says nothing to the server and ends the connection itself after about 2 s.
- **Older Xray keeps a Shadowsocks 2022 connection open after our end**: 26.2.6 for 300 s, 26.9.30 for
  about 1 s. The table shows this for the older servers but does not count it as ours: every byte
  arrives.
- **A wrong key and an unsuitable server look the same** to the client: `reality_rejected`. A wrong
  user is told apart: `proxy: closed` after a finished handshake.
- **A wrong password often looks like silence.** Xray and v2ray-core (VMess, Shadowsocks before 2022),
  shadowsocks-rust and -libev do not close the connection, so the client only sees `proxy: timeout`, and
  the reference hangs as well. Trojan servers may hand a stranger to a web site, whose answer comes back.
