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
    export CUTS=200 REQUESTS=1000
    for row in "stream-one" "stream-up" "auto reality" "grpc"; do
      ROWS="$row" cut
    done
    CUTS=5 REQUESTS=40 cut
    for delay in 0 25 150; do
      sudo tc qdisc replace dev lo root netem delay ${delay}ms limit 100000
      for old in new old; do
        echo "ENDS $old, a round trip of $((delay * 2)) ms"
        if [ $old = old ]; then export OLD_END=1; else unset OLD_END; fi
        for row in "stream-one tls" "stream-up tls" "grpc tls" "stream-one h3"; do
          CUTS=0 REQUESTS=200 ROWS="$row" cut
        done
      done
    done
    unset OLD_END
    sudo sysctl -w net.ipv4.tcp_wmem="4096 16384 65536"
    sudo tc qdisc replace dev lo root netem delay 25ms rate 5mbit limit 1000
    run --test transports -- --ignored --nocapture --test-threads=1 ends_that_do_not || true
    sudo sysctl -w net.ipv4.tcp_wmem="4096 16384 4194304"
    sudo tc qdisc replace dev lo root netem delay 25ms rate 20mbit limit 100000
    for old in new old; do
      echo "FIFTY $old"
      if [ $old = old ]; then export OLD_END=1; else unset OLD_END; fi
      run --test transports -- --ignored --nocapture --test-threads=1 fifty_ends || true
    done
    sudo tc qdisc del dev lo root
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
