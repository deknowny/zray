# Which servers this client was tried against

`.github/workflows/servers.yml` runs `lab/compat.py`, last on 24.12.2026, not every night any more:
releases of the servers people really run (`lab/servers.json`: versions pinned by install scripts of panels, checked by SHA-256;
shadowsocks-libev, trojan, nginx, haproxy and Caddy are the packages of Ubuntu) and this client.
This page and the table of each run hold its results only. A second client on the same links
tells a fault of ours from one of the server; how it did is not published.
By hand: `ZRAY=… XRAY=… python3 -I lab/compat.py`.

Steps: 3 MB both ways; our end closed first; UDP of 1 to 7000 bytes; 30 s of silence; the server
restarted under a running client; a wrong user; a wrong key. Other fingerprints go through the
first step only.

Apart from these, `compat.py --beside`: XHTTP and gRPC over TLS behind nginx, haproxy and Caddy, 15 new
clients one after another, each with a download of 21 MB and short connections in bursts of 8 beside it.
It needs a loopback with an MTU of 1500. nginx may end a response twice, with its headers and with an empty
DATA frame; an earlier version of this client closed the whole connection over it and failed 43 times of
75 with that MTU and 3 of 75 with the usual 65536. The other steps keep 65536: with 1500 some servers drop UDP of 7000 bytes.

## Hours of work (24.12.2026)

`lab/soak.py`: one client for five hours over a network that every minute or two moves, breaks, loses packets or
swallows them, or whose server restarts; talks, downloads, short and torn connections, UDP. Every 15 minutes
everything is closed and what the client still holds is measured. WebSocket, HTTPUpgrade, XHTTP and gRPC, all over TLS, and
Hysteria 2, plain and with Salamander, against Xray 26.11.9 and Hysteria 2.14.1:

- Descriptors 10 to 13 in every silence. No failure away from an event. After an event a message was through in 0.1 to
  0.2 s (median), 4.3 s at worst.
- Memory the program itself uses: WebSocket and HTTPUpgrade 79 to 80 KB from the first hour to the last, but for one
  measurement of 241; gRPC and XHTTP 101 to 391 KB without a direction, 101 or 102 once their connections were closed.
- Hysteria 2 keeps its connection open and uses 148 to 244 KB, the last two hours as the first. What it uses goes with the
  age of the connection, not of the program: 148 to 207 KB up to 110 s after its handshake, in the first hour and in the
  fifth, 176 to 244 KB later. **One point is not explained:** in one of three clients the very last measurement was
  314 KB, and still was after 5 minutes of silence on the same connection, which had lived through 52 s of lost packets.
  The list of sent packets that BBR keeps gave no room back then and does since: on another stand, after a long upload
  and a silence, 83 KiB in use instead of 238. Whether that was it was not measured.
- A closed connection of Hysteria 2 or TUIC used to stay in memory until the next one was opened: 192 to 219 KB in use
  15 minutes after the server had gone. Nothing added up: 144 to 151 KB after each of 20 closings in a row. Now it is let go,
  78 to 80 KB 90 s after the server has gone and after each of 20 closings, and the next connection is as quick, 0.1 s.
  gRPC and XHTTP go down to 102.
- The whole process had 7 to 12 MB in the silences.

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
| Xray 25.1.1 | x-ui 1.8.9 | all pass | all pass |
| Xray 1.8.10 | 3x-ui 2.3 | all pass | all pass |
| sing-box 1.14.10 | s-ui 1.7 | all pass | all pass |
| sing-box 1.12.12 | close to s-ui 1.3 | all pass | all pass |
| mihomo 1.19.35 | its listeners | all pass | all pass |
| shoes 0.3.8 | | all pass | all pass |

With a site of the second kind chrome, firefox, safari, edge and qq were tried, with Vision. For `android` this
client sends Chrome's hello.

The second, post-quantum signature of the server (ML-DSA-65, `pqv` in links) was tried with Xray 26.11.9 only, in
`tests/signature.rs`: it is accepted, and with another key, or from a server that does not sign, refused.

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

| server | link | step | what is seen |
|---|---|---|---|
| shoes 0.3.8 | Trojan, Shadowsocks | UDP | no answer |
| v2ray-core, both | all | UDP of 7000 bytes | lost or another answer |
| shadowsocks-libev | aes-256-gcm | UDP of 7000 bytes | no answer |

UDP up to 1200 bytes passes on v2ray-core and shadowsocks-libev.

## Transports (23.12.2026)

| kinds | servers |
|---|---|
| VLESS over WebSocket and gRPC with TLS, VMess over WebSocket | Xray, sing-box, mihomo, v2ray-core; shoes without gRPC |
| VLESS over gRPC with REALITY | Xray, sing-box, mihomo |
| VLESS over HTTPUpgrade with TLS | Xray, sing-box |
| VLESS over XHTTP with TLS and with REALITY, `mode=auto` | Xray from 25.8.3 on, shoes |

All steps pass, with these remarks:

- XHTTP to Xray 25.1.1 fails with status 400. Xray's notes to 25.3.6 say that servers must
  be updated for newer clients. Xray 1.8.10 has no XHTTP.
- XHTTP to Xray 25.3.6, which Hiddify 14.2 installs, passes.
- gRPC to sing-box 1.8.8.h4, Hiddify's own build: told of our end at once, it lost the whole answer. Now our
  end is told after 2 s of silence in the answer, and everything returns.
- sing-box 1.12.12 loses the first byte of a connection over HTTPUpgrade when it comes less than 1 ms after its
  101 (it logs `unknown version: 91`, the second byte of our header). `lab/first_byte.py`, a bare socket
  without this client and without TLS: 370 of 110037 with UDP and 293 of 132449 with TCP right after the 101,
  none of 42075 and 46613 after 1 ms. This client waits for the 101, so there is nothing to mend here;
  sing-box 1.14.10 loses none. This is the loopback: on a busy server the window may be wider, not measured.
  So the table does not fail when only the first datagram to 1.12.12 is lost.
- Not explained: with Xray 26.11.9, HTTPUpgrade and TLS, under load, the first datagram had no answer 4 times
  of 18941, without `unknown version` in the server's log. `lab/udploss.py`
  lost none there until the machine ran out of UDP ports: over VLESS with HTTPUpgrade Xray
  keeps the port of every association for as long as was watched, 75 s, after the client has gone.
  Over Trojan it lets them go at once, and so does sing-box.
- nginx, haproxy and Caddy in front of Xray 26.11.9, holding the certificate, pass WebSocket, gRPC, HTTPUpgrade
  and XHTTP. haproxy refuses HTTPUpgrade without `Sec-WebSocket-Key`, and sing-box refuses a request
  that has it. This client asks without the key and,
  when refused, once more with it, and passes both.
- WebSocket, HTTPUpgrade and XHTTP over TLS cannot tell the server that our end closed: all bytes return
  and the connection stays open. With VMess over WebSocket sing-box and mihomo do the same, while Xray,
  v2ray-core and shoes end the stream. With these transports and with Shadowsocks 2022 this client ends the
  connection itself: after 7 s of silence in an answer that went on after our end, after 30 s if all of it
  came before, counted from when our last bytes have arrived. An answer with longer pauses is cut there, and
  the application sees an ordinary end. Without any answer 30 s of silence are an error, `proxy: timeout`.
  So over these transports the server keeps a connection for up to 30 s after the application has left. Behind an
  nginx with 512 `worker_connections` 20 new short ones a second, for a minute, over XHTTP brought HTTP 500 for 226 and
  228 of 1200; 5 a second brought none. More `worker_connections` on the server help: count
  30 for every new connection a second.
- Everywhere else the server ends the connection after our end, unless the path to it has died, with a change of
  network for one: then nothing comes any more. This client gives such a connection up with `proxy: timeout`
  after 30 s of silence, with an answer or without. An application that closed its connection altogether looks
  the same to a local proxy as one that only finished sending, so it is waited for just as long; an answer that
  begins later is lost. What HTTP/2 flow control still holds back of an upload goes on for as long as it moves, and
  is given up after 300 s in which none of it does; what waits in the system's send buffer is not seen and counts as sent.
- The end of our side closes an AnyTLS stream altogether, the answer included. So it is told only after 7 s of silence
  in the answer, or after 30 s without any, and both begin anew whenever some of the upload goes out. A longer pause
  cuts the answer, and the application sees an ordinary end; without any answer it sees `proxy: timeout`. A target that
  waits for our end hears of it that late. What counts as gone out may still be here: up to 32 KiB in the last two TLS
  records, and what the system's send buffer holds. So on a slow line our end may follow right behind the data all the
  same. If the answer had begun before, as with a handshake, the answer to the upload is then lost without an error. The
  records alone need those 7 s below some 4.7 KB/s; with the system's buffer, which we do not limit, a faster line does,
  too. Without any answer the application sees the timeout, and if the line needs more than those 30 s, it may be false.
  With a server of the second version it may also be true and come sooner: after 45 s without a word from the server, or
  10 s if it has not said yet that it reached the target, we ask whether it is there. Without an answer within 20 s
  after the queue with the question last moved the connection is closed, also when the question itself is still here,
  and what was left of the upload is lost. Rarely a timeout is false after a whole answer: when our end left at once,
  and the server, busy with frames that carry no data, confirms it more than 30 s after the last of the upload had gone
  out. An upload that the target takes and leaves unanswered until our end arrives whole but ends with `proxy: timeout`
  too: after our end neither the official server nor sing-box tells whether the target closed or is still silent. If the
  server ends the stream in the middle of an upload, the answer is whole and the writer gets an error after it; the
  reader does if the application had ended before. See [a cut upload](transports.md#a-cut-upload). How much of what had
  left the target read, nobody tells: such an upload looks like a whole one.
- On a shared connection a `shutdown` that succeeds may mean only that the data was handed to the connection, not that
  the server has it. Over AnyTLS, and over Trojan and Shadowsocks inside HTTP/2, HTTP/3, gRPC or XHTTP, it is so: as soon
  as the data is in the queue of its stream, `shutdown` returns, also on a line that stands still. Over HTTP/2 that is
  mostly at once, because all queues above the connection hold 64 KiB together. With `packet-up` the bodies of its
  requests come on top, about 352 KiB and up to 384 with the last piece; see [XHTTP](transports.md). If the server ends
  the stream without taking the rest, the reader gets the error, after the answer. Whoever wants to know has to read to
  the end.
- Over AnyTLS `shutdown` waits until the data is in the queue of its stream, 64 KiB, and no longer than 2 s without any
  of it moving, there or further on: the target may take no more until somebody reads its answer. From there it has yet
  to pass the queue of the connection, 64 KiB more, before it goes out to the network. While this second queue moves,
  `shutdown` waits for room in the first. It looks at the second only every 2 s, so it may return almost 4 s after the
  last movement there. But the network takes whole frames of up to 16 KiB from there, so a line that needs longer than 2
  s for one, below some 8 KB/s, looks as if it stood still. Our answers to the server's questions behind the data do not
  count. The rest goes out while the application reads, and if the server ends the stream before that, the reader gets
  the error, after the answer. Only the last two TLS records, up to 32 KiB, that wait behind that queue for the system
  to take them are not seen: if just those are still here when the server ends the stream, nobody hears of it. An
  application that leaves after its `shutdown` does not take the rest along: that still goes out, then the end, and what
  the target answers is thrown away. The connection serves nobody else meanwhile. Only with a server of the first
  version of the protocol, which does not confirm an end, it may then go to the next stream as soon as the end is in its
  queue: their bytes do not mix, but the new stream waits behind the rest of the old one. An application that stays sees
  the end of its answer from such a server only when our end has left that queue. If the queue stands still for 20 s
  after our end has joined it, with nothing from the server either, if the server ends the stream or if the connection
  breaks before that, it gets an error, except that the end is an ordinary one if only our end was still in the queue
  and the connection did not break. Our end joins the queue only after the 7 s or 30 s above, so the application hears
  of a queue that stands still after some 27 s, or 50 s without any answer. With such a server, and with any until its
  settings have come, the last two records, up to 32 KiB, may be lost if the connection breaks or the client itself is
  closed right after that, or after `network_changed()` or `revive()`, when this client closes such a connection as soon
  as our end has left the queue, though the network may still be alive. Nobody hears of it. If the network takes nothing
  for 10 s, or not everything within 30 s, the rest is lost, and nobody here hears of it. Then the stream gets no end,
  which would say that this was all; its connection is closed instead. AnyTLS has no other sign of a cut upload, and
  what the target sees of this one depends on the server. If only the end and its confirmation are missing by then, the
  connection stays. At most 256 such streams stay, with at most 8 MiB that have not reached a queue; beyond 256 those go
  first whose end is told already, beyond 8 MiB the oldest that have some. An application that leaves without `shutdown`
  gives its stream up at once. Right over TCP or TLS and over WebSocket nobody would tell even the reader, so there
  `shutdown` waits for as long as it takes.
- Over Shadowsocks, Trojan, gRPC and XHTTP's `stream-one` and `stream-up` our end is told after 2 s of silence. Xray's
  server ends the connection a second after it hears the end, so an answer that begins 3 s after the question or later
  is lost there, and so is the rest of one that pauses that long. With sing-box and mihomo it arrives. The price of the
  2 s: a target that waits for our end answers that much later with sing-box. With Xray's server its answer never comes,
  over VMess, which tells the end at once, neither.
- What stays of it with Xray's server over `stream-one` and `stream-up`, on a line of 300 ms there and back that loses 1
  % of its packets, 100 requests at once: of 4000 answers to applications that ended before them none was empty and 1
  was cut (44 were empty when the end was told at once); of 1000 that paused for 1.5 s in the middle 14 were cut (11,
  and 22 empty). In a run before that 2 of 4000 were empty. A pause that lasts longer than 2 s, the time of a lost
  packet included, still ends the answer. **A cut answer looks whole**: the server ends it like any other. An
  application that ended first sees the end of its answer up to 1 s later, and 2.4 s later from a server that keeps such
  sessions for 4 s.
- **An upload that is never answered** arrives whole, but the application sees an error, not an ordinary end, over
  VLESS, Shadowsocks, Trojan and TUIC. Programs that send and do not wait for an answer, such as some that ship
  logs, will notice. The server does not tell whether the target took everything and closed or could not be
  reached: Xray's sends the same VLESS answer without data and the same end for both. A false error is better
  than data that only look delivered. One byte from the target is enough, and the end is ordinary. VMess and
  Hysteria 2 do tell, and so does AnyTLS when the target closes before our end.
- Over VLESS, TUIC and Shadowsocks with the method `none` a target may end its side at once without a word and read on
  (`nc -l < /dev/null > file`). So while our side is open such an end is an ordinary one, seen at once, and the upload
  goes on for as long as the server takes it, whatever the pauses. The error comes with the application's own end: `shutdown` returns it, and the
  local proxy resets the connection instead of ending it. An application that ended first gets it when it reads. One that
  leaves after reading the end, without ending its own side, does not hear of it; a direct connection to a target
  that says nothing would not tell it either. What the application sent before its own end is still delivered, however
  slowly; when the server takes nothing of it for 300 s, the error is `proxy: timeout`.
- When a connection breaks, `zray run -links` lets go of the server at once and resets the client later: 1 s after a
  break, 10 s after a silence of the server. A reset destroys what the system holds for a client and has not passed on
  yet, and this is the time to read it. So a client that has read everything hears of the error that much later. One
  that begins later, or reads too slowly to finish in time, still loses the last of the answer; it gets an error, not
  an ordinary end. Nobody waits for a client that has reset the connection, nor when the program stops. That a
  client left without a reset cannot be seen, nor on Windows a reset by one that had ended its side before: they are
  waited for to the end. At most 256 clients are waited for at once; the others are reset immediately. On macOS a
  client that begins to read at the very moment of the reset may never be told of it and waits for more.
- Some servers pass on only a part of such an upload, or nothing, once the target has ended its side. Whatever is
  lost, the application gets an error for it; if it closes the connection at once then, the last of what it sent may
  not arrive. If a target answers and ends in the middle of an upload, the whole answer comes first, and over XHTTP's
  `packet-up` and AnyTLS an error for what was lost after it, see [a cut upload](transports.md#a-cut-upload). Checked
  with Xray 26.11.9, sing-box 1.14.10, shoes 0.3.8 and the official TUIC server.
- A first answer 1, 3, 10 and 29 s after our end arrives, one after 31 or 60 s does not: with sing-box 1.14.10 over
  WebSocket, HTTPUpgrade, HTTP/2, gRPC, Vision, Trojan and VMess, and with Xray 26.11.9 over WebSocket, HTTPUpgrade and
  XHTTP with TLS. Elsewhere Xray itself ends the connection earlier: after 1 s with Vision, XHTTP with REALITY and VMess
  over WebSocket, after 3 s with gRPC and Trojan.
- UDP of 7000 bytes is lost by v2ray-core here too.

## Hysteria 2 (23.12.2026)

hysteria 2.0.0, 2.2.4, 2.4.5, 2.6.1, 2.8.2 and 2.14.1, sing-box 1.8.8.h4, 1.12.12 and 1.14.10, mihomo 1.19.35, with and without
salamander; shoes 0.3.8 without. 3 MB both ways, 30 s of silence, a restart of the server and a wrong password (`proxy: auth`) pass.
Remarks:

- **Our end closed first**: told of it at once, hysteria itself lost part of the answer, up to all of it. Now our
  end is told after 2 s of silence, and all six versions return everything.
- **UDP of 7000 bytes** comes back only from shoes; hysteria, mihomo and sing-box 1.8.8.h4 do not answer it,
  sing-box 1.12.12 and 1.14.10 answer with the first 4096 bytes, as v2ray-core does with 2048 over Trojan:
  the server cuts, not this client.
  Up to 1200 bytes pass everywhere.
- hysteria 2.8.0 crashed under the first connections. Its notes to 2.8.1, a day later, name that crash, so
  2.8.2 is tried instead.
- A server that stops reading and ends without a byte of an answer has thrown the rest of the upload away. That is
  an error for whoever writes or ends after it. But a target may also end its side without a word and read on. So
  while our side is open such an end is an ordinary one, seen at once, and the upload goes on for as long as the
  server takes it, whatever the pauses. If something is lost then, the next write or `shutdown` returns the error, and
  `shutdown` waits until QUIC has taken the rest. An application that ended its side first sees the server's
  end only when QUIC has taken all, and an error if something was lost before that. Either wait ends with
  `proxy: timeout` when QUIC has taken nothing for 300 s. One that leaves does not hear of a loss. If it had ended its
  side before, the rest still goes out, unless QUIC takes nothing for 10 s. If not, all is given up at once.
  After any answer the end is ordinary. What QUIC had taken before the server stopped is not known to be lost, and
  nothing is said about it. The same holds for Hysteria 1.

## Hysteria 1 (23.12.2026)

`tests/hysteria1.rs`, against the last official server of that version, 1.3.5, and sing-box 1.14.10: TCP, a target by
name, 30 streams at once, a half-close, UDP to two peers, with and without XPlus, 13 s of silence, a path that
loses every 15th datagram, port hopping, and three refusals.

- The official server cuts its UDP packets to the datagram size the client offers, not to what a packet has
  room for. Offered Chrome's 65536, packets over about 1200 bytes came late or never. This client offers 1150.
- It returns no more than 4096 bytes of a UDP answer; the rest is lost. sing-box returns 7000 whole.
- Both close the connection at once after a wrong password, and the reason may not arrive before that. The error is
  `proxy: auth` either way. A wrong XPlus password looks like UDP that does not get through.
- A UDP session that the server refuses is an error with the server's words for whoever sends or receives; one that it
  ends later is an ordinary end for the receiver, after the datagrams that came before. The server that ends a session
  before any answer to it gives no reason, and that is a refusal without words, an error for both.
- Both follow a client that hops: one stream lived through 35 s of hops every 10 s, from new sockets to other ports,
  and no answer took longer than 35 ms on a path of 30 ms.

## Congestion control in a narrow way (23.12.2026)

Uploads of 2 MB to the official TUIC server and to hysteria, three times each. Only a simulated way of
10 Mbit/s and 25 ms each way, and only uploads: what comes down is up to the server. No real network was tried.

- **BBR alone** takes 1.7-1.8 s. A queue of 200 ms overflows never, one of 20 ms loses 77-119 datagrams of about
  1500. **Cubic alone** takes 1.8-1.9 s, and 4.6-4.8 s when 1 % is lost, where BBR stays at 1.7-1.8 s.
- **Side by side**, with a queue of 200 ms, Cubic finishes first: 2.7 s against 3.5 s. With one of 20 ms it falls
  behind our BBR: 4.1-5.3 s, while next to another Cubic it takes 3.0-3.7 s. With 1 % lost it falls behind with
  either queue.
- So over TUIC BBR is used when the link asks for it, `congestion_control=bbr`, and Cubic otherwise. Hysteria 2
  uses BBR when the link names no speed.

## What was learned

- **The client version matters.** Xray 26.7.28 refused every connection that claimed version 1.8.24
  and accepts 26.11.9 from the same client. Neighbouring versions accept both.
- **Old Xray and a site with ML-KEM.** When the hello offers X25519MLKEM768 and the borrowed site
  picks it, Xray 25.1.1 and 1.8.10 refuse the client; Xray's notes say support came in 25.5.16. A
  hello without that group passes. This client tries one after `reality_rejected`, which costs a
  second handshake and needs a budget of more than one (`client::HANDSHAKES`).
- **New Xray and a hello without ML-KEM.** From 26.9.30 on Xray's server refused the older hellos
  of Edge and QQ, which have no such group. This client sends the hello of Edge 159 for `edge` and Chrome's for `qq`;
  both have it.
- **Some servers drop the answer when told of our end at once.** shadowsocks-libev, trojan and
  sometimes trojan-go lost part or all of 100 000 bytes when this client passed the application's
  half-close on within milliseconds. Now, with Trojan, Shadowsocks, Hysteria 2 and gRPC, it does so after 2 s of silence
  in the answer, and five runs of five on each of the three return everything (`lab/closing.py`).
- **Older Xray keeps a Shadowsocks 2022 connection open after our end**: 26.2.6 for 300 s, 26.9.30 for
  about 1 s. Every byte arrives, and this client ends the connection itself (see Transports), so the step passes.
- **A wrong key and an unsuitable server look the same** to the client: `reality_rejected`. A wrong
  user is told apart: `proxy: closed` after a finished handshake.
- **A wrong password often looks like silence.** Xray and v2ray-core (VMess, Shadowsocks before 2022),
  shadowsocks-rust and -libev do not close the connection, so the client only sees `proxy: timeout`.
  Trojan servers may hand a stranger to a web site, whose answer comes back.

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
