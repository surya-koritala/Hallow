#!/bin/bash
# Sends logs to Hallow and counts what arrives here: load.sh FIRST_MACHINE BYTES [SECONDS] [CONNECTIONS]
set -euo pipefail
cd "$(dirname "$0")"
first=$1 bytes=$2 seconds=${3:-60} connections=${4:-32}
half=$(($(nproc) / 4))
sinks=0-$((half - 1)),$((2 * half))-$((3 * half - 1))
senders=$half-$((2 * half - 1)),$((3 * half))-$((4 * half - 1))
sudo sysctl -qw net.core.rmem_max=67108864 net.core.wmem_max=67108864 \
  net.ipv4.tcp_rmem="4096 1048576 67108864" net.ipv4.tcp_wmem="4096 1048576 67108864"
[ -x endure ] || rustc --edition 2021 -O -o endure ../syslog-race/endure.rs
taskset -c "$sinks" ./endure sink 0.0.0.0:19080 127.0.0.1:19081 2>/dev/null &
trap 'kill %1; wait %1 2>/dev/null || true' EXIT
sleep 1
echo $$ >load.pid
taskset -c "$senders" ./endure load --to "$first:5514" --ctl 127.0.0.1:19081 --conns "$connections" --threads 8 \
  --drain 60 --size "$bytes" --steps "0:5,0:$seconds" --pidfile load.pid 2>/dev/null | python3 -c '
import json, sys
r = json.load(sys.stdin)
speed, missing = r["steps"][-1]["delivered_eps"], r["check"]["missing"]
print(f"{speed:,} logs a second, missing {missing:,}, doubled", r["doubled"], "unmasked", r["leaks"])'
