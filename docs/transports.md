# Transports on the wire

What captures and official builds (Xray 26.11.9, sing-box, shoes 0.3.8) showed beyond the RFCs and the
public settings pages, and what this client does about it.

## XHTTP

- `/` is added to the end of the path only when the session or the sequence number goes in the path.
- `xPaddingObfsMode` turns on the other padding settings; without it padding goes in `Referer`.
- `tokenish` padding is random letters and digits; its length is counted in HPACK's Huffman code.
- Data in headers and cookies is base64url without `=`, in numbered pieces: `Name-0` and `name_0`.
  Without `uplinkChunkSize` a piece has 3000 to 4000 characters in a header and 2000 to 3000 in a
  cookie, and never fewer than 64.
- Names of tables in `sessionIDTable`: `Base62`, `Alphabet`, `ALPHABET`, `alphabet`, `BASE36`,
  `base36`, `HEX`, `hex`, `number`. Any other text is a table itself.
- Xray 26.11.9 ignores `sessionPlacement` and `sessionKey`, though links have them. Here they mean
  `sessionIDPlacement` and `sessionIDKey`.

- `mode=auto` is `packet-up` over TLS and `stream-one` over REALITY: a server behind a CDN that let
  only `packet-up` through answered Xray 26.11.9 with `auto` and nobody with `stream-up`.
- Xray offers `h2` and `http/1.1` for gRPC whatever `alpn` the link has; links with
  `alpn=http/1.1` and gRPC exist and work.

Refused by name: XHTTP over HTTP/1.1 (without TLS, or when the server chooses it) and over HTTP/3 (`alpn=h3`),
`downloadSettings`, and any word or value of `extra` this client does not know.

- XHTTP over TLS: Xray offers `h2` and `http/1.1` and then speaks HTTP/1.1 only if the link says exactly
  `alpn=http/1.1`, whatever the server chose; with a server that chose `h2` it fails. This client speaks
  what the server chose.

## Decisions

- A stream counts as open when the request has left, not when the response has come: some servers
  answer only after the first bytes of the body.
- A connection the server closed before the first request is the server's answer: no second try.
- WebSocket, HTTPUpgrade and XHTTP's `packet-up` do not pass on the end of the application's data.
  WebSocket has no half-close, and Xray behind HTTPUpgrade answers one by breaking the connection,
  with the response that was already on its way.
- gRPC tells the end of the application's data after the answer has been quiet for 2 s, or when the call is over.
  HTTP/2 can say it at once, but sing-box 1.8.8 then drops the rest of the answer. Xray 26.11.9 as a client waits
  2 s as well and ends the whole call then; this client only its own half.
- HTTPUpgrade asks without `Sec-WebSocket-Key` first: sing-box refuses a request that has it. A web server
  in front may refuse one that has not. After status 400 or 426 the opening asks once more with the key,
  on a new connection and within its budget, and the next connections send the key for 10 minutes.
  A failed request with the key ends that at once. The limit is for a server that takes the key for a real
  WebSocket: it answers 101, so nothing fails in the transport.
- One request carries at most 3 KiB of data in headers, which fits in a server's usual 8 KiB limit.

## Several uploads at once (HTTP/2)

Xray 26.11.9 as an XHTTP server lets 1 MiB be on its way over one connection, all streams together. So one
connection sends at most 1 MiB per round trip: about 140 Mbit/s with 60 ms, 84 with 100 ms, 42 with 200 ms.
Only a line faster than that notices. Eight files of 512 KB with 60 ms, the slowest of them, over a real server
(median of 20):

| Line | 1 connection | 2 | 3 |
|---|---|---|---|
| no limit | 0.378 s | 0.259 s | 0.257 s |
| 400 Mbit/s | 0.395 s | 0.290 s | 0.283 s |
| 200 Mbit/s | 0.415 s | 0.350 s | 0.349 s |
| 100 Mbit/s | 0.521 s | 0.514 s | |
| 30 Mbit/s | 1.301 s | 1.277 s | |

One file goes over one connection in any case, and downloads gain nothing from more. A link that wants more
connections says so in `xmux`.

Tried for small requests beside eight uploads, at 30 and 100 Mbit/s and 60 to 200 ms, and left off. These numbers
are from the simulator, one run of each case, not from a real network:

- A second connection once the only one has no window left: the requests take 22 to 26 % less time. It costs one more
  handshake and makes the worst of the next files worse, since the new connection starts with a small congestion
  window: with a file every 100 ms (30 Mbit/s, 60 ms) 6.7 s instead of 1.4 s.
- At most 32 KB unsent in the socket, so that small requests need not wait behind files already there: 12 to 17 % less,
  not enough for an option that not every system has. With 128 KB 0 to 8 %.
- With that, also a part of the window kept for small requests: up to 4 points more, but one file of 20 MB can take
  4 % longer.

## The first bytes in pieces (`fm`)

Links made for Xray may carry `fm`, its `finalmask` in JSON. This client does masks of the type `fragment` in
`tcp` and refuses everything else in `fm` by name: other types, `udp`, unknown fields, negative numbers, ranges
that run backwards, and all of it for Hysteria2 and XHTTP over HTTP/3.

What the settings mean was measured on Xray 26.11.9 (23.12.2026) with a server that writes down sizes and times:

- The masks work below TLS and REALITY, in the order of the list: each cuts what the one before it wrote.
- `packets`: `tlshello` puts the first ClientHello into several TLS records; the second one, after a
  HelloRetryRequest, stays whole. `1-3` cuts the first to the third write into the socket, `1` only the first.
- `lengths`: bytes of the first piece, the second and so on; the last entry is for all further pieces.
- `delays`: milliseconds after each piece, also after the last one. Records of `tlshello`
  are one write if the only entry is 0 or there is none; with `0`, `0` or `0-5` each is a write of its own, which
  the next mask sees.
- `maxSplit`: at most so many pieces, the last with all that is left; empty pieces count. 0 is no limit.
- `5-9` is a random value for every use, and 9 is never drawn.

**An empty first record breaks the RFC.** `lengths` that begin with `0` ask `tlshello` for a TLS record with nothing
in it, which RFC 8446 (section 5.1) forbids for handshake records. OpenSSL takes it, servers in Go, Xray among them,
answer with an alert. This client sends it because the link asks for it.

The hello itself stays the same, so REALITY works with it. Silence of the server counts from the last piece. The
pauses are part of the time an opening has: a link with long ones ends with a timeout.

## What the application must tell

The library does not watch the device. An application on a phone calls two functions of `Outbound`:

- `network_changed()` once for every change of network. The system tells the application: `NWPathMonitor`
  on iOS, `ConnectivityManager` on Android. Both also report when nothing changed, so compare with what
  was there before and call only for another interface or another own address. Put empty `NetworkNotes`
  into `Platform::network` first: the notes are about the former network.
- `revive()` when the process runs again after a suspension. It asks whether the connections are alive and
  does not replace `network_changed()`: if both happened, call both.

A call by mistake is not free, though it starts no handshake itself. Over HTTP/2 new requests no longer wait
for the open connections, so the next one may open another. Hysteria2 goes on from a new socket and gives up
the connection if the server does not answer within 1 to 3 s, which on a bad network may end one that lived.

Without the call only silence shows that the connections are dead. In `ci/netlab.py` (XHTTP, 80 ms there and
back, an application that waits 5 s and tries again after one more) a message right after a change of address
took 6.25 s, and with the call 0.29 s, or 0.46 to 0.57 s beside a download. The 6 s are the application's own
patience: with another it is another number.

No call helps when the own address and the interface stay and the connections are dead all the same: a change
of NAT, another network with the same address, any change under a VPN. There is nothing to tell then, and the
rules for silent connections below are all there is.

## Silent connections (HTTP/2)

- A new request on a connection that was silent for a second waits for the answer to a `PING`, up to
  three round trips (300 ms to 3 s). After one and a half another connection is opened beside it, and the
  request takes whichever is ready first. Application data is never sent twice.
- While the first is still in doubt, the connection opened instead of it may be silent for 4.5 s: two silent
  connections mean a slow network rather than a dead one, and a third handshake would only make it slower.
  The price: if both die within 15 s and nobody says that the network changed, a request goes on to a third
  after 4.5 s, not after a fraction of a second. With 3 s a jammed 12 KB/s network got a third connection
  in the simulator, with 4 s it did not.
- Tried and left off: a second connection as soon as the only one is in use. In the simulator (80 ms there and
  back) a request right after a silent change of network took 0.24 s instead of 6.24 s, and eight uploads at
  once 1.2 s instead of 1.5 s, for one more handshake. But when both connections were in use at the change and
  the network punished the third handshake within a minute, there was no answer for that minute, where one
  connection had it after 6.24 s. An application that says that the network changed has the gain without it.
- `zray run` finds out by itself that the network changed: at every new client, and every second while there
  are clients, it asks the system which own address leads to the server's address of the last connection.
  Nothing is sent. Another own address, or one that was away and is back, counts as a change; what comes and
  goes on the other version of IP does not. A new IPv6 address of the same network counts only when the old
  one is gone. If the server has a name, the loss of the used version of IP counts too, when the own address
  is gone and the other version has a route. The notes about which hellos the network cuts are forgotten at a
  change. The library does none of this, see "What the application must tell". What `zray run` cannot see that
  way, so that only the silence shows it:
  - another network that gives the same address, if the old one was away for less than a second or while
    there were no clients;
  - a change of NAT or of anything else behind the own address;
  - any change under a VPN: the address of the tunnel stays.
- A silent connection stays for 15 s and takes requests again if it answers. Its streams are not broken
  sooner.
- gRPC servers by default hang up on a client that sends `PING` more often than every five minutes while
  no data goes. So gRPC asks an open silent connection after 330 s, not 45, and no transport sends more
  than two `PING`s with requests before the server sends something. The numbers (5 minutes, 2 strikes)
  are the defaults in gRPC's public keepalive guide (grpc.io/docs/guides/keepalive and `doc/keepalive.md`);
  no reference server was tried.
