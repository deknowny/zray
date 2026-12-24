#!/usr/bin/env bash
# The tests against one reference program. They are marked #[ignore], read the program's path from the
# environment and may skip themselves without it, so look first that it is there.
set -euo pipefail

need() { test -x "${!1}"; }
run() { cargo test --locked "$@"; }

case "$1" in
  xray)
    need XRAY_BIN
    cut() { run --test transports -- --ignored --nocapture --test-threads=1 a_cut_upload || true; }
    run --test transports --no-run
    export CUTS=5 REQUESTS=40 CUT_SIZE=20000000
    for round in $(seq 1 40); do
      for row in "hidden in query" "alpn=http/1.1"; do
        echo "ROUND $round"
        ROWS="$row" cut
      done
    done
    export CUTS=100 REQUESTS=0 CUT_SIZE=2000000
    for row in "packet-up tls" "hidden in query" "alpn=http/1.1"; do
      echo "SMALL"
      ROWS="$row" cut
    done
    exit 0
    run --no-fail-fast --test client --test fragments --test transports --test vless_reference --test local --test signature -- --ignored --nocapture --test-threads=1
    run --test protocols -- --ignored --nocapture --test-threads=1 xray
    ;;
  sing-box)
    need SING_BOX_BIN
    run --test transports -- --ignored --nocapture --test-threads=1 every_transport an_answer
    run --test protocols -- --ignored --nocapture --test-threads=1 sing_box
    run --test anytls -- --ignored --test-threads=1 sing_box
    run --test tuic -- --ignored --nocapture --test-threads=1 sing_box
    run --test hysteria1 -- --ignored --nocapture --test-threads=1 sing_box
    ;;
  shoes)
    need SHOES_BIN
    run --no-fail-fast --test shoes -- --ignored --test-threads=1
    run --test transports -- --ignored --nocapture --test-threads=1 every_transport an_answer
    run --test protocols -- --ignored --nocapture --test-threads=1 shoes
    run --test tuic -- --ignored --nocapture --test-threads=1 shoes
    ;;
  hysteria)
    need HYSTERIA_BIN
    run --test hysteria2 -- --ignored --test-threads=1
    run -p zray-quic --test reference -- --ignored --test-threads=1
    run -p zray-quic-tokio --test shared -- --ignored --test-threads=1
    HYSTERIA_REF="$HYSTERIA_BIN" run -p zray-hysteria2 --test reference -- --ignored --test-threads=1 --skip tuning_sweep
    ;;
  anytls)
    need ANYTLS_BIN
    run --test anytls -- --ignored --test-threads=1 official
    ;;
  hysteria1)
    need HYSTERIA1_BIN
    run --test hysteria1 -- --ignored --nocapture --test-threads=1 official
    ;;
  tuic-server)
    need TUIC_SERVER_BIN
    run --test tuic -- --ignored --nocapture --test-threads=1 official
    ;;
  itself)
    run --lib -- --ignored
    # A WebSocket server that compresses: none of the programs above does.
    cargo build --locked --bin zray
    python3 -m venv .tools/ws
    .tools/ws/bin/pip install --quiet --only-binary :all: --require-hashes -r lab/ws-requirements.txt
    .tools/ws/bin/python lab/ws_deflate.py target/debug/zray
    ;;
  *) echo "no tests against this program" >&2; exit 2 ;;
esac
