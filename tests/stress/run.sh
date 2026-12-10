#!/bin/bash
# Corre las pruebas de stress del proxy. Usar desde la raíz del repo, después de make:
#   ./tests/stress/run.sh
# Deja los resultados en tests/stress/resultados/ (una línea JSON por corrida).
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$DIR/../.." && pwd)
OUT=$DIR/resultados
mkdir -p "$OUT"
ulimit -n 8192

python3 "$DIR/echo_server.py" > /dev/null 2>&1 &
EP=$!
"$ROOT/bin/socks5d" -p 11080 -P 18080 -u juan:1234 -a admin:secreto > /dev/null 2>&1 &
SP=$!
trap 'kill $SP $EP 2>/dev/null' EXIT
sleep 1

cd "$DIR"
echo "conexiones maximas"
python3 bench_maxconns.py 600 > "$OUT/maxconns.jsonl"

echo "descarga de 2 GB"
: > "$OUT/download.jsonl"
for r in 1 2 3 4 5; do python3 bench_download.py 2000000000 >> "$OUT/download.jsonl"; done

echo "tiempo de establecimiento"
: > "$OUT/latency.jsonl"
for r in 1 2 3; do
    for n in 1 500; do
        python3 bench_latency.py $n >> "$OUT/latency.jsonl"
        python3 bench_latency.py $n f >> "$OUT/latency.jsonl"
    done
done

echo "throughput con N conexiones"
: > "$OUT/tput.jsonl"
for n in 1 2 5 10 25 50 100 250 500; do
    p=2; [ $n -eq 1 ] && p=1
    for r in 1 2 3; do
        python3 bench_tput.py -n $n -p $p -d 5 -w 2 >> "$OUT/tput.jsonl"
        sleep 1
    done
done
echo "listo: resultados en $OUT"
