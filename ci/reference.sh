#!/usr/bin/env bash
# The tests against one reference program. They are marked #[ignore], read the program's path from the
# environment and may skip themselves without it, so look first that it is there.
set -euo pipefail

need() { test -x "${!1}"; }
run() { cargo test --locked "$@"; }

case "$1" in
  xray)
    need XRAY_BIN
    # A directory of its own for each: in a common one cargo takes the copies for the same package.
    SIDES="sides/a-main ."
    top="$PWD"
    mkdir -p programs
    for side in $SIDES; do
      cd "$top/$side"
      name="$(echo "$side" | tr -c 'a-z0-9\n' '-')"
      built="$(CARGO_TARGET_DIR="$top/target/$name" cargo test --locked --test transports --no-run 2>&1 | tee /dev/stderr | sed -n 's/^ *Executable.*(\(.*\))$/\1/p')"
      cp "$built" "$top/programs/$name"
    done
    cd "$top"
    sha256sum programs/*
    test "$(sha256sum programs/* | cut -d' ' -f1 | sort -u | wc -l)" = 2
    order="$SIDES"
    back=". sides/a-main"
    for round in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
      # First five together, then one alone.
      if [ "$round" -gt 6 ]; then export ONE=$((round % 5)); fi
      for side in $order; do
        cd "$top/$side"
        echo "ROUND $round SIDE $side"
        "$top/programs/$(echo "$side" | tr -c 'a-z0-9\n' '-')" --ignored --nocapture --test-threads=1 an_upload_survives_a_line_that_gets_slow 2>&1 | grep -E "SLOWER|SEEN|test result|error" || true
      done
      if [ "$order" = "$SIDES" ]; then order="$back"; else order="$SIDES"; fi
    done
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
