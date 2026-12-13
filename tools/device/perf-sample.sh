#!/bin/sh
# Только чтение. Во время замера с клиента LAN выводит CSV в stdout.
# ssh root@<роутер> 'sh -s -- 30' < tools/device/perf-sample.sh
set -u
seconds="${1:-30}"
case "$seconds" in ''|*[!0-9]*) exit 2;; esac
[ "$seconds" -ge 1 ] && [ "$seconds" -le 300 ] || exit 2
wan="$(awk '$2=="00000000" && $8=="00000000" {print $1; exit}' /proc/net/route)"
for m in qca_nss_drv ecm; do
  if [ -d "/sys/module/$m" ]; then echo "# $m=loaded"; else echo "# $m=absent"; fi
done
# Читаем только число ускоренных соединений, если прошивка экспортирует счётчик.
echo 'uptime_s,interface,rx_mbps,tx_mbps,packets_s,cpu_pct,busiest_core_pct,mem_available_kib,ecm_ipv4_accelerated'
i=0
while [ "$i" -le "$seconds" ]; do
  echo "tick $(cut -d' ' -f1 /proc/uptime)"
  grep '^cpu' /proc/stat
  grep '^MemAvailable:' /proc/meminfo
  for f in /sys/kernel/debug/ecm/ecm_nss_ipv4/accelerated_count /sys/kernel/debug/ecm/ecm_front_end_ipv4/accelerated_count; do
    if [ -r "$f" ]; then echo "accel $(cat "$f")"; break; fi
  done
  cat /proc/net/dev
  i=$((i + 1))
  [ "$i" -gt "$seconds" ] || sleep 1
done | awk -v wan="$wan" '
$1=="tick" {time=$2; total=peak=0; mem=acc=""; next}
$1=="accel" && $2 ~ /^[0-9]+$/ {acc=$2; next}
$1=="MemAvailable:" {mem=$2; next}
$1 ~ /^cpu[0-9]*$/ {
  n=$1; t=0; for(j=2;j<=9;j++) t+=$j
  idle=$5+$6
  if (n in prev && t>prev[n]) {
    usage=100*(1-(idle-rest[n])/(t-prev[n]))
    if (n=="cpu") total=usage; else if (usage>peak) peak=usage
  }
  prev[n]=t; rest[n]=idle; next
}
$1 ~ /:$/ {
  n=$1; sub(/:$/, "", n)
  if (n!=wan && n !~ /^mitt[0-9]+$/) next
  known=(n in last); dt=time-last[n]; p=$3+$11
  if (known && dt>0 && $2>=rx[n] && $10>=tx[n] && p>=pk[n])
    printf "%.2f,%s,%.3f,%.3f,%.0f,%.1f,%.1f,%s,%s\n",time,n,($2-rx[n])*8/1000000/dt,($10-tx[n])*8/1000000/dt,(p-pk[n])/dt,total,peak,mem,acc
  rx[n]=$2; tx[n]=$10; pk[n]=p; last[n]=time
}'
