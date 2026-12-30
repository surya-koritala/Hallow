#!/bin/bash
# Hallow with its own network layer: hallow.sh INTERFACE SECOND_MACHINE [CORES]
# With LINUX=1 it uses the network code of Linux. This changes settings of the network card.
set -euo pipefail
cd "$(dirname "$0")"
card=$1 second=$2 cores=${3:-0,8,1,9}
queues=$(tr ',' '\n' <<<"$cores" | wc -l)
hallow=${HALLOW:-../../target/release/hallow}
config=$(mktemp)
sed "s/SECOND_MACHINE/$second/" hallow.toml >"$config"

sudo ethtool -L "$card" combined "$queues" || true
number=0
for irq in $(grep "$card-Tx-Rx" /proc/interrupts | cut -d: -f1); do
  cut -d, -f$((number % queues + 1)) <<<"$cores" | sudo tee "/proc/irq/$irq/smp_affinity_list" >/dev/null
  number=$((number + 1))
done
if [ -n "${LINUX:-}" ]; then
  sudo ip link set dev "$card" mtu 9001
  sudo ethtool -G "$card" rx 1024 || true
  echo 0 | sudo tee "/sys/class/net/$card/napi_defer_hard_irqs" "/sys/class/net/$card/gro_flush_timeout" >/dev/null
  exec taskset -c "$cores" "$hallow" run -c "$config"
fi
sudo ip link set dev "$card" mtu 3498
sudo ethtool -G "$card" rx 8192 || true
echo 2 | sudo tee "/sys/class/net/$card/napi_defer_hard_irqs" >/dev/null
echo 200000 | sudo tee "/sys/class/net/$card/gro_flush_timeout" >/dev/null
echo 512 | sudo tee /proc/sys/vm/nr_hugepages >/dev/null
exec sudo HALLOW_NET="$card:$cores" taskset -c "$cores" "$hallow" run -c "$config"
