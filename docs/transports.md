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

Refused by name: XHTTP over HTTP/1.1 (without TLS, or `alpn=http/1.1`) and over HTTP/3 (`alpn=h3`),
`downloadSettings`, and any word or value of `extra` this client does not know.

## Decisions

- A stream counts as open when the request has left, not when the response has come: some servers
  answer only after the first bytes of the body.
- After 10 s of silence a connection gets a PING before a new request; without an answer in 3 s
  another connection is used. A request after a pause does not wait for TCP to notice a break.
- A connection the server closed before the first request is the server's answer: no second try.
- WebSocket and HTTPUpgrade do not pass on the end of the application's data. WebSocket has no
  half-close, and Xray behind HTTPUpgrade answers one by breaking the connection, with the response
  that was already on its way.
- One request carries at most 3 KiB of data in headers, which fits in a server's usual 8 KiB limit.
