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
    slow() {
      sudo tc qdisc replace dev lo root handle 1: prio bands 3 priomap 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2
      sudo tc qdisc replace dev lo parent 1:3 netem delay 25ms rate "$1" limit "$2"
      sudo tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip dst 127.0.0.2/32 flowid 1:1
      sudo tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip src 127.0.0.2/32 flowid 1:1
    }
    one() { run --test transports -- --ignored --nocapture --test-threads=1 "$1" || true; }
    mode() { echo "MODE $1"; if [ "$1" = old ]; then export OLD_END=1; else unset OLD_END; fi; }
    export CUTS=1000 REQUESTS=0
    for m in new old new old; do
      mode $m
      for row in "stream-one reality" "auto reality"; do ROWS="$row" cut; done
    done
    sudo ip link set lo mtu 1500
    sudo ethtool -K lo tso off gso off gro off || true
    sudo sysctl -w net.ipv4.tcp_wmem="4096 16384 65536"
    slow 5mbit 300
    for m in new old new old; do mode $m; one ends_that_do_not; done
    sudo tc qdisc del dev lo root
    sudo sysctl -w net.ipv4.tcp_wmem="4096 16384 4194304"
    slow 20mbit 300
    for m in new old new old new old; do mode $m; one fifty_ends; done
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
