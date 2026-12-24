# Which part measures what. $1: the folder of the results. No rounds: made-up numbers, to look at the log.
OUT=$1
ROUNDS=$(cat lab/rounds)
case $PART in
  a) kinds="vision plain trojan" ;;
  b) kinds="xhttp-reality xhttp-tls" ;;
  c) kinds="grpc-reality ws-tls" ;;
  d) kinds="vmess-ws ss-aes256 ss-chacha" ;;
esac
if [ "$ROUNDS" = 0 ]; then
  echo "made up: $kinds 12345.6 MB/s"
  echo '{"round": 0, "client": "made-up", "down_mb_s": 12345.6}' > "$OUT/results.jsonl"
  exit 0
fi
set -e
python3 ci/tools.py xray
export ROUNDS XRAY="$PWD/.tools/xray" ZRAY="$PWD/target/release/zray" OUT="$OUT/results.jsonl" BUDGET=2400
exec python3 -I lab/speed.py $kinds
