#!/bin/sh
# Одна заявка, одна фоновая задача. Даже аварийный выход не блокирует следующий замер.
D="$(cd "$(dirname "$0")" && pwd)"
. "$D/mitt-lib.sh"
mkdir -p "$STATE" "$LOG"
trap 'rm -f "$STATE/speed.request.run"' EXIT
start_bg speed-worker "$BIN/mi-tt-ctl" speed "$RUN"
worker="$(cat "$STATE/speed-worker.pid")"
wait "$worker"
rc=$?
rm -f "$STATE/speed-worker.pid"
if [ "$rc" != 0 ]; then
  now=$(date +%s)
  printf '{"state":"done","at":%s,"started":%s,"ping":{"primary":null,"backup":null},"direct":{"error":"speed"},"tunnel":{"error":"speed"}}\n' "$now" "$now" >"$STATE/speed.json.tmp" && mv -f "$STATE/speed.json.tmp" "$STATE/speed.json"
  mlog "замер не выполнен"
  exit 1
fi
mlog "замер скорости завершён"
