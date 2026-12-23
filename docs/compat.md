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

## Transports (23.12.2026)

| kinds | servers |
|---|---|
| VLESS over WebSocket and gRPC with TLS, VMess over WebSocket | Xray, sing-box, mihomo, v2ray-core; shoes without gRPC |
| VLESS over gRPC with REALITY | Xray, sing-box, mihomo |
| VLESS over HTTPUpgrade with TLS | Xray, sing-box |
| VLESS over XHTTP with TLS and with REALITY, `mode=auto` | Xray from 25.8.3 on, shoes |

All steps pass, with these remarks:

- XHTTP to Xray 25.1.1 fails with status 400 in both clients. Xray's notes to 25.3.6 say that servers must
  be updated for newer clients. Xray 1.8.10 has no XHTTP.
- XHTTP to Xray 25.3.6, which Hiddify 14.2 installs, passes.
- gRPC to sing-box 1.8.8.h4, Hiddify's own build: told of our end at once, it lost the whole answer. Now our
  end is told after 2 s of silence in the answer, and everything returns.
- HTTPUpgrade to sing-box works here and fails in the reference ("unrecognized reply").
- sing-box 1.12.12 loses the first byte of a connection over HTTPUpgrade when it comes less than 1 ms after its
  101 (it logs `unknown version: 91`, the second byte of our header). `lab/first_byte.py`, a bare socket
  without this client and without TLS: 370 of 110037 with UDP and 293 of 132449 with TCP right after the 101,
  none of 42075 and 46613 after 1 ms. This client waits for the 101, so there is nothing to mend here;
  sing-box 1.14.10 loses none. This is the loopback: on a busy server the window may be wider, not measured.
  So the table does not fail when only the first datagram to 1.12.12 is lost.
- Not explained: with Xray 26.11.9, HTTPUpgrade and TLS, under load, the first datagram had no answer 4 times
  of 18941 here and 15 of 13223 in the reference, without `unknown version` in the server's log. `lab/udploss.py`
  lost none there until the machine ran out of UDP ports: over VLESS with HTTPUpgrade Xray
  keeps the port of every association for as long as was watched, 75 s, after the client has gone. It does so
  after the reference client too. Over Trojan it lets them go at once, and so does sing-box.
- nginx, haproxy and Caddy in front of Xray 26.11.9, holding the certificate, pass WebSocket, gRPC, HTTPUpgrade
  and XHTTP. haproxy refuses HTTPUpgrade without `Sec-WebSocket-Key`; the reference sends it, and sing-box
  refuses the reference, so the two servers seem to want opposite things. This client asks without the key and,
  when refused, once more with it, and passes both.
- WebSocket, HTTPUpgrade and XHTTP over TLS cannot tell the server that our end closed: all bytes return
  and the connection stays open. With VMess over WebSocket sing-box and mihomo do the same, while Xray,
  v2ray-core and shoes end the stream. With these transports and with Shadowsocks 2022 this client ends the
  connection itself: after 7 s of silence in an answer that went on after our end, after 30 s if all of it
  came before, counted from when our last bytes have arrived. An answer with longer pauses is cut there, and
  the application sees an ordinary end. Without any answer 30 s of silence are an error, `proxy: timeout`.
- Everywhere else the server ends the connection after our end, unless the path to it has died, with a change of
  network for one: then nothing comes any more. This client gives such a connection up with `proxy: timeout`
  after 30 s of silence, with an answer or without. An application that closed its connection altogether looks
  the same to a local proxy as one that only finished sending, so it is waited for just as long; an answer that
  begins later is lost. What HTTP/2 flow control still holds back of an upload gets 300 s; what waits in
  the system's send buffer is not seen and counts as sent.
- The end of our side closes an AnyTLS stream altogether, the answer included. So it is told only after 7 s of
  silence in the answer, or after 30 s without any. A longer pause cuts the answer, and the application sees an
  ordinary end; without any answer it sees `proxy: timeout`. A target that waits for our end hears of it that late.
  An upload that the target takes and leaves unanswered until our end arrives whole but ends with `proxy: timeout`
  too: after our end neither the official server nor sing-box tells whether the target closed or is still silent.
- Over Shadowsocks, Trojan and gRPC our end is told after 2 s of silence. Xray's server ends the connection a second
  after it hears the end, so an answer that begins 3 s after the question or later is lost there, and so is the rest
  of one that pauses that long. With sing-box and mihomo it arrives. The price of the 2 s: a target that waits
  for our end answers that much later with sing-box. With Xray's server its answer never comes, over VMess, which
  tells the end at once, neither.
- **An upload that is never answered** arrives whole, but the application sees an error, not an ordinary end, over
  VLESS, Shadowsocks and Trojan. Programs that send and do not wait for an answer, such as some that ship logs, will
  notice. The server does not tell whether the target took everything and closed or could not be reached: Xray's
  sends the same VLESS answer without data and the same end for both. A false error is better than data that only
  look delivered. One byte from the target is enough, and the end is ordinary. VMess and Hysteria 2 do tell, and so
  does AnyTLS when the target closes before our end. TUIC was not tried with a missing target.
- A first answer 1, 3, 10 and 29 s after our end arrives, one after 31 or 60 s does not: with sing-box 1.14.10 over
  WebSocket, HTTPUpgrade, HTTP/2, gRPC, Vision, Trojan and VMess, and with Xray 26.11.9 over WebSocket, HTTPUpgrade and
  XHTTP with TLS. Elsewhere Xray itself ends the connection earlier: after 1 s with Vision, XHTTP with REALITY and VMess
  over WebSocket, after 3 s with gRPC and Trojan.
- UDP of 7000 bytes is lost by v2ray-core here too, in both clients.

## Hysteria 2 (23.12.2026)

hysteria 2.0.0, 2.2.4, 2.4.5, 2.6.1, 2.8.2 and 2.14.1, sing-box 1.8.8.h4, 1.12.12 and 1.14.10, mihomo 1.19.35, with and without
salamander; shoes 0.3.8 without. The reference client is sing-box 1.14.10. 3 MB both ways, 30 s of silence,
a restart of the server (the reference mostly hangs after it) and a wrong password (`proxy: auth`) pass.
Remarks:

- **Our end closed first**: told of it at once, hysteria itself lost part of the answer, up to all of it. Now our
  end is told after 2 s of silence, and all six versions return everything. The reference still loses most
  or all of it with every server here.
- **UDP of 7000 bytes** comes back only from shoes; hysteria does not answer it, sing-box answers
  with the first 4096 bytes, as v2ray-core does with 2048 over Trojan: the server cuts, not this client.
  The reference gets no answer from any of them. Up to 1200 bytes pass everywhere here,
  while the reference gets nothing at all through hysteria 2.0.0 and 2.2.4: since 2.8.2 its notes say that
  newer clients have no UDP with older servers.
- hysteria 2.8.0 crashed under the first connections. Its notes to 2.8.1, a day later, name that crash, so
  2.8.2 is tried instead.

## Hysteria 1 (23.12.2026)

`tests/hysteria1.rs`, against the last official server of that version, 1.3.5, and sing-box 1.14.10: TCP, a target by
name, 30 streams at once, a half-close, UDP to two peers, with and without XPlus, 13 s of silence, a path that
loses every 15th datagram, port hopping, and three refusals.

- The official server cuts its UDP packets to the datagram size the client offers, not to what a packet has
  room for. Offered Chrome's 65536, packets over about 1200 bytes came late or never. This client offers 1150,
  the one place where its hello differs from Chrome's besides ALPN.
- It returns no more than 4096 bytes of a UDP answer; the rest is lost. sing-box returns 7000 whole.
- Both close the connection at once after a wrong password, and the reason may not arrive before that. The error is
  `proxy: auth` either way. A wrong XPlus password looks like UDP that does not get through.
- Both follow a client that hops: one stream lived through 35 s of hops every 10 s, from new sockets to other ports,
  and no answer took longer than 35 ms on a path of 30 ms.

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
  half-close on within milliseconds. Now, with Trojan, Shadowsocks, Hysteria 2 and gRPC, it does so after 2 s of silence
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

## What the exchange tells about the server

No step above needed the name or the version of the server, and nothing in this table shows a version
directly. What a client can notice is a refusal of one particular form, and each has its own answer:

| what is seen | seen with | what this client does |
|---|---|---|
| `reality_rejected`, then success without X25519MLKEM768 | Xray 25.1.1, 1.8.10 with such a site | a second hello |
| an error status to HTTPUpgrade without `Sec-WebSocket-Key` | haproxy in front | asks again with the key |
| status 400 to XHTTP | Xray 25.1.1 | `http_status`; the server must be updated |
| the end of the answer missing after our end | hysteria, shadowsocks-libev, trojan, trojan-go, sing-box 1.8.8 with gRPC | our end is told after 2 s of silence |

So the client should go by the refusal and remember what worked, not guess the program: the same refusal
may come from several of them, and `reality_rejected` also means a wrong key.
