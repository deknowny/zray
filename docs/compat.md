# Which servers this client was tried against

`cargo test --test matrix -- --ignored` runs `lab/compat.py`: releases of the servers people really
run (`lab/servers.json`: versions pinned by install scripts of panels, checked by SHA-256), this
client, and Xray 26.11.9 as the reference client on the same links. The full table is in its output.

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
| every server | X25519 | android | passes | refused |

## What was learned

- **The client version matters.** Xray 26.7.28 refused every connection that claimed version 1.8.24
  and accepts 26.11.9 from the same client. Neighbouring versions accept both.
- **Old Xray and a site with ML-KEM.** When the hello offers X25519MLKEM768 and the borrowed site
  picks it, Xray 25.1.1 and 1.8.10 refuse the client; Xray's notes say support came in 25.5.16. A
  hello without that group passes. This client tries one after `reality_rejected`, which costs a
  second handshake and needs a budget of more than one (`client::HANDSHAKES`).
- **New Xray and a hello without ML-KEM.** From 26.9.30 on the reference's own edge and qq are
  refused. Ours pass because for these names we send Chrome's hello, not a real Edge's or QQ's.
- **A wrong key and an unsuitable server look the same** to the client: `reality_rejected`. A wrong
  user is told apart: `proxy: closed` after a finished handshake.
