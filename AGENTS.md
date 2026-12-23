# AGENTS.md

Rules for everybody who changes zray, people and agents alike.

## What it is

A proxy client in Rust, compatible with Xray on the wire: a server and a destination in, a
reliable stream or datagrams out. A library, and the `zray` command with a local SOCKS port.
Not a VPN: no TUN, system proxy, routes by site, GeoIP or FakeDNS. The code knows nothing about the
programs that use the library.

The README says only what was checked: what works, what does not, what it was tested against. "Better"
and "faster" need numbers and the way they were measured.

## Other people's code

The license of every file must be true. New files are under MIT. Files marked MPL-2.0 descend from a port
of Xray-core: do not copy from them into new files, and take the mark off only together with the code,
after the replacement was compared with the original. `NOTICE` lists them.

- Write from RFCs, protocol descriptions and captures of exchanges. Do not open the sources of Xray,
  REALITY, uTLS, sing-box, hysteria or tuic while writing the same part, and do not add them here.
- Somebody's code translated to Rust is still their code. So are their comments, names, tables, help
  texts and test data.
- Reference programs run as black boxes: an official release with a pinned checksum.
- Test vectors come from RFCs or are computed here; write the source next to them.
- Only the values of a protocol are shared: numbers, labels, the order of fields, names of settings.

## Structure

- A new protocol, transport or way to choose a path is a pure state machine (sans-IO). In: bytes,
  datagrams, network events, time and randomness. Out: bytes, datagrams, "wake me at T" and events.
  No sockets, clocks, threads or tokio inside.
- One thin layer of I/O on top. Backpressure is explicit; no needless copies or queues.
- Older code on `AsyncRead`/`AsyncWrite` changes step by step, and every step keeps working.
- `unsafe` only with its invariants written down and tested. No global mutable state.
- No lock is held across an `.await`.

## Behaviour

- The network and share links are untrusted. Parsers do not panic; lengths and counts have limits.
- An unknown or unsupported setting is an error with its name, not silently wrong work.
- Only an explicit setting turns the certificate check off.
- A break, a dead or slow server, a change of network, a half-close: a clear error, not a hang.
- The fingerprint and the order of records change only together with `tests/fixtures`.

## Dependencies

- Pure Rust: no C, C++, Go or system crypto libraries. Dependencies of tests are the exception.
- `default-features = false`, the needed features listed, and a comment on what the crate is for.
- Errors are typed with `thiserror`. No `anyhow`, no `Box<dyn Error>`.

## Tests

- New behaviour needs a test; parsing untrusted data also needs a fuzz target.
- A protocol is compared with a reference in both directions, over TCP and UDP. Where that is not
  possible yet, the test says why.
- No live servers or links of other people in tests or CI. Bad networks are made by the Linux kernel.

## Logs and data

- `tracing` messages are short, lower case, in English, with fields.
- Keys, short IDs, tokens and content never reach the log, only lengths and reasons.
- The repository is public. Code, tests, comments and commit messages hold no real addresses or
  domains, captures of other people's connections, internal names, paths or personal data. For
  examples: `example.com`, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32.

## Done means

`cargo fmt --check`, `cargo clippy` and the tests are clean, and the documentation says what is there.
