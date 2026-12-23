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

Refused by name: XHTTP over HTTP/1.1 (without TLS, or `alpn=http/1.1`) and over HTTP/3 (`alpn=h3`),
`downloadSettings`, and any word or value of `extra` this client does not know.

## Decisions

- A stream counts as open when the request has left, not when the response has come: some servers
  answer only after the first bytes of the body.
- After 10 s of silence a connection gets a PING before a new request; without an answer in 3 s
  another connection is used. A request after a pause does not wait for TCP to notice a break.
- A connection the server closed before the first request is the server's answer: no second try.
- WebSocket, HTTPUpgrade and XHTTP's `packet-up` do not pass on the end of the application's data. WebSocket has no
  half-close, and Xray behind HTTPUpgrade answers one by breaking the connection, with the response
  that was already on its way.
- One request carries at most 3 KiB of data in headers, which fits in a server's usual 8 KiB limit.

## Silent connections (HTTP/2)

- A new request on a connection that was silent for a second waits for the answer to a `PING`, up to
  three round trips (300 ms to 3 s). Without an answer it goes to another connection. Application data
  is never sent twice.
- A silent connection stays for 15 s and takes requests again if it answers. Its streams are not broken
  sooner.
- gRPC servers by default hang up on a client that sends `PING` more often than every five minutes while
  no data goes. So gRPC asks an open silent connection after 330 s, not 45, and no transport sends more
  than two `PING`s with requests before the server sends something. This comes from gRPC's public
  keepalive guide and was not compared with a reference server.
