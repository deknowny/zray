# Which part measures what. $1: the folder of the results.
OUT=$1
case $PART in
  a|b) kind=xhttp-reality ;;
  c) kind=xhttp-tls ;;
  d) kind=grpc-tls ;;
esac
exec python3 -I lab/media.py --side "main=$PWD/clients/main" --side reference= \
  --kind $kind --rounds "$(cat lab/rounds)" --cache "$OUT/../programs" --out "$OUT/results.jsonl"
