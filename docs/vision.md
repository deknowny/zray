# Vision on the wire

Only what an observer of the exchange sees and what is needed to work with it. `zray` is written from
this description and compared with official Xray builds run as a black box.

Vision is a flow of VLESS over an outer TLS 1.3 (or REALITY) on plain TCP. It hides TLS inside TLS:
padding masks the lengths of the first records, and when the inner connection turns out to be TLS 1.3
itself, its records go past the outer TLS, without a second encryption.

## VLESS request and response

The client sends the VLESS request header with the flow `xtls-rprx-vision` and, in the same record of
the outer TLS, the first block. The server sends the response header (version `0`, one byte with the
length of the addons, the addons) and right after it its own first block.

## Blocks

Each direction starts with blocks of its own:

```text
[16 bytes of the user ID, only before the first block of a direction]
command          1 byte
data length      2 bytes, big-endian
padding length   2 bytes, big-endian
data
padding          any bytes, the receiver skips them
```

| command | meaning |
| --- | --- |
| 0 | another block follows |
| 1 | no more blocks: plain data inside the outer TLS follows, without any headers |
| 2 | no more blocks: the bytes that follow go straight into TCP, below the outer TLS |

- Data may be empty: the request header then leaves without application data, when the application
  waits for the server to speak first.
- A block with the user ID is at most 8192 bytes long.
- When a direction does not start with the user ID, it has no blocks. A server passes such data on
  as it is; what a client should do with such a response was not observed.
- The receiver reads blocks as a stream: they need not match the records of the outer TLS.
- After command 2 the sender encrypts nothing more with the outer TLS in that direction and does not
  send close_notify. The receiver takes everything after the record with that block as it is.

## When the direct mode is allowed

After the switch the content is visible outside, so it must look like the outer TLS 1.3 going on:
whole `17 03 03` records only. For the client's direction:

1. the response held an inner ServerHello that chose TLS 1.3 (supported_versions, 0x002b, with 0x0304)
   and a usual TLS 1.3 cipher suite (0x1301 to 0x1303; rarer suites were not observed);
2. the block with command 2 ends exactly where an inner record ends, and that record is application
   data (`17 03 03`).

When the inner connection is not TLS, or not TLS 1.3, the masking ends with command 1. The server
decides for its own direction; the client has to follow either command at any time.
