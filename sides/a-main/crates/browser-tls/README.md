# zray-browser-tls

One implementation of how a connection looks on the wire, for REALITY, MTProxy FakeTLS and TLS
transports.

No C: every primitive is from [rock](https://github.com/deknowny/rock-crypto) (X25519, ML-KEM-768,
P-256/P-384, AES-GCM, ChaCha20-Poly1305, SHA-2, HKDF, HMAC, ECDSA, Ed25519, RSA verification).
X.509 path and name checks are rustls-webpki with rock behind its signature trait.

| Module | What |
| --- | --- |
| `profile` | Chrome 159, Edge 159, Firefox 162, Safari 27, Android WebView 153 and Telegram for Android (FakeTLS) hellos |
| `hello` | the ClientHello generator: suites, extension order (Chrome permutes), GREASE per role, X25519MLKEM768 + X25519 real shares, ALPN/ALPS, compress_certificate, ECH GREASE, padding, PSK |
| `handshake`, `layer` | the TLS client without IO: bytes, time and randomness come from the caller. TLS 1.3; TLS 1.2 (ECDHE with AES-GCM or ChaCha20-Poly1305, no resumption) for servers without 1.3 |
| `client`, `stream` | the same over a tokio stream: HRR (P-256/P-384), key schedule, AES-128/256-GCM and ChaCha20-Poly1305, CompressedCertificate (brotli/zlib/zstd), CertificateVerify, delegated credentials and the record size limit (Firefox offers them), client flight as Chrome (CCS, [EE with ALPS] Finished in one record), tickets and resumption, KeyUpdate |
| `verify` | WebPki over anchors (Mozilla's or the platform's), the host's platform verifier (Android via FFI), REALITY's verifier lives in `zray` |
| `faketls` | MTProxy FakeTLS: the same hello byte for byte, signature only in the random; records with the browser's first flight |
| `shaping` | record sizes after the handshake: browser record boundaries, padding of small records for MTProto payloads, first flight, jittered keepalive interval |

Every browser profile also has a short variant without X25519MLKEM768 (`post_quantum: false`), one
TCP segment on the wire. Current browsers do not send such a hello, so it is derived from the full
one and is not a capture.

`Template::captured_from` names the browser and version a profile was compared with. Chrome 159 sends
the same hello on macOS, Windows and Linux; Edge 159 sends Chrome's without the trust anchor IDs.
Firefox 162 is the same on Windows and Linux. After several failed connections in a row Firefox drops
compress_certificate from its next tries; this is not reproduced.

Tests: `tests/fingerprint.rs` (hello against the fixtures), `tests/local_server.rs`
(an independent rustls server: every suite, HRR, resumption, KeyUpdate, failures),
`tests/interop.rs` (real servers; `BROWSER_TLS_OFFLINE=1` skips), `tests/faketls.rs`.

Fixtures:

- `chrome159/*.bin`: Chrome 159.0.8154.113 on macOS, captured with a local listener. `hello-*` are
  first hellos, `resumed-*` offer a ticket, `retry-*` hold both hellos of a connection whose server
  answered with a HelloRetryRequest (`retry-cookie-*`: with a cookie).
- `safari273/*.bin`: the same from Safari 27.3 on macOS 27.3 (no resumption: Safari does not resume
  with a server whose certificate it refused). `safari27/*.bin`: Safari 27.2.
- `chrome159-windows/*.bin`, `edge159/*.bin`: Chrome 159.0.8154.59 and Edge 159.0.4402.55 on Windows,
  captured the same way on a CI machine.
- `firefox162/*.bin`: Firefox 162.0, `hello-1..4` and `retry-1`, `retry-resumed-1` on Windows, the
  rest on Linux. `hello-5..8` and `resumed-2..3` have long names, `resumed-4` a short ticket: they
  settle the length of its ECH GREASE.
- `flows/*.jsonl`: Chrome's record flow (direction, type, length, time) to www.google.com. No
  contents.
- `chromium-webview160/*.bin`: Chromium's own Android build of WebView 160 in an emulator, without
  field trials. It sends no ECH GREASE; Google's builds 149 and 153 were seen to send it.
- `android-webview/*.bin`, `telegram-android/*.bin`: synthetic, written by `generate.py`. Only the
  constant fields describe the real client; everything per connection is generated.
