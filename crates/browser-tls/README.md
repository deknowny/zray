# zray-browser-tls

One implementation of how a connection looks on the wire, for REALITY, MTProxy FakeTLS and TLS
transports.

No C: every primitive is from [rock](https://github.com/deknowny/rock-crypto) (X25519, ML-KEM-768,
P-256/P-384, AES-GCM, ChaCha20-Poly1305, SHA-2, HKDF, HMAC, ECDSA, Ed25519, RSA verification).
X.509 path and name checks are rustls-webpki with rock behind its signature trait.

| Module | What |
| --- | --- |
| `profile` | Chrome 153, Android WebView 153, Safari 27 and Telegram for Android (FakeTLS) hellos |
| `hello` | the ClientHello generator: suites, extension order (Chrome permutes), GREASE per role, X25519MLKEM768 + X25519 real shares, ALPN/ALPS, compress_certificate, ECH GREASE, padding, PSK |
| `client`, `stream` | TLS 1.3 client: HRR (P-256/P-384), key schedule, AES-128/256-GCM and ChaCha20-Poly1305, CompressedCertificate (brotli/zlib), CertificateVerify, client flight as Chrome (CCS, [EE with ALPS] Finished in one record), tickets and resumption, KeyUpdate |
| `verify` | WebPki over anchors (Mozilla's or the platform's), the host's platform verifier (Android via FFI), REALITY's verifier lives in `zray` |
| `faketls` | MTProxy FakeTLS: the same hello byte for byte, signature only in the random; records with the browser's first flight |
| `shaping` | record sizes after the handshake: browser record boundaries, padding of small records for MTProto payloads, first flight, jittered keepalive interval |

Tests: `tests/fingerprint.rs` (hello against the fixtures), `tests/local_server.rs`
(an independent rustls server: every suite, HRR, resumption, KeyUpdate, failures),
`tests/interop.rs` (real servers; `BROWSER_TLS_OFFLINE=1` skips), `tests/faketls.rs`.

Fixtures:

- `chrome153/*.bin`, `safari27/*.bin`: ClientHello records of Chrome for Testing 153.0.8010.12 and
  Safari 27.2 on macOS 27.2.1, captured with a local listener.
- `flows/*.jsonl`: Chrome's record flow (direction, type, length, time) to www.google.com. No
  contents.
- `android-webview/*.bin`, `telegram-android/*.bin`: synthetic, written by `generate.py`. Only the
  constant fields describe the real client; everything per connection is generated.
