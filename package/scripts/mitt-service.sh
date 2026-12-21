#!/bin/sh
# mi-lumruri: служба (цикл). Запускает и перезапускает клиент TrustTunnel и nfqws2, применяет полную политику после их
# готовности, выполняет заявки панели (apply.request, restart.request, diag.request, zapret-test.request, lists-update.request), раз в сутки проверяет
# обновления готовых списков сайтов. Работает без WAN: туннель подключится сам, когда появится связь;
# до этого трафик «через TrustTunnel» блокируется (unreachable) или идёт напрямую, если так выбрано в профиле.
D="$(cd "$(dirname "$0")" && pwd)"
. "$D/mitt-lib.sh"
INTERVAL="${MITT_INTERVAL:-5}"

engines_stop() {
  local f n d
  # клиенты всех туннелей, в том числе исчезнувших из настроек
  for f in "$STATE"/trusttunnel*.wanted "$STATE"/trusttunnel*.pid "$STATE"/singbox*.wanted "$STATE"/singbox*.pid "$STATE"/awg*.wanted "$STATE"/awg*.pid; do
    [ -e "$f" ] || continue; n="$(basename "$f")"; n="${n%.*}"; rm -f "$STATE/$n.wanted"; pid_stop "$n"
  done
  for n in nfqws2 dnsproxy dnstunnel tgws; do rm -f "$STATE/$n.wanted"; pid_stop "$n"; done
  # прежний TUN удаляется ядром не сразу: новый клиент и ожидание ниже не должны застать старый mitt<n>
  ctl wait 10000 tun-gone mitt0
  for d in "$SYS"/class/net/mitt*; do [ -e "$d" ] && ctl wait 10000 tun-gone "$(basename "$d")"; done
  return 0
}
engines_start() {
  # защищённый DNS — первым: dnsmasq стока (а через него и клиент TrustTunnel, разрешающий имя сервера) уже
  # отправляет вопросы в этот прокси; запущенный после клиента, он оставлял того без адреса сервера
  if [ -f "$RENDER/dns-proxy.args" ]; then
    touch "$STATE/dnsproxy.wanted"
    # аргументы по одному в строке, без пробелов (формирует рендер)
    # shellcheck disable=SC2046
    if ! pid_alive dnsproxy; then
      rm -f "$STATE/dns-proxy.json"
      set -- $(cat "$RENDER/dns-proxy.args")
      if ! grep -qx -e '--backup-doh' "$RENDER/dns-proxy.args"; then set -- "$@" --fallback "$(resolv_file)"; fi
      start_bg dnsproxy "$BIN/mi-tt-dns" "$@" --status "$STATE/dns-proxy.json"
      ctl wait 2000 ok -- "$BIN/mi-tt-dns" --probe 127.0.0.1:5453 example.com
    fi
  fi
  # DoH/DoT для доменов туннеля: сокеты привязаны к TUN туннеля DNS (до его появления вопросы не уходят); запасного пути нет
  if [ -f "$RENDER/dns-tunnel.args" ]; then
    touch "$STATE/dnstunnel.wanted"
    # shellcheck disable=SC2046
    pid_alive dnstunnel || start_bg dnstunnel "$BIN/mi-tt-dns" $(cat "$RENDER/dns-tunnel.args") --status "$STATE/dns-tunnel.json"
  fi
  # программы туннелей (tunnels.list): все запускаются сразу, затем ожидание их TUN. sing-box — из модуля в RAM; модуля
  # нет (флешка не подключена) — туннель не запускается, его правила действуют по политике отказа
  local n started=""
  for n in $(tun_nums); do
    tun_ctx "$n"
    if pid_alive "$TP" && tun_ready "$TD"; then touch "$STATE/$TP.wanted"; continue; fi
    if [ "$TE" = sing-box ]; then
      if [ ! -x "$(module_bin sing-box)" ]; then mlog "туннель $n: модуль sing-box недоступен — сервер не запущен"; continue; fi
      touch "$STATE/$TP.wanted"
      pid_alive "$TP" || start_bg "$TP" ${MITT_SB_WRAP:-} "$(module_bin sing-box)" run -c "$TR/sing-box.json"
    elif [ "$TE" = amneziawg ]; then
      if [ ! -x "$(module_bin amneziawg)" ]; then mlog "туннель $n: модуль amneziawg недоступен — сервер не запущен"; continue; fi
      touch "$STATE/$TP.wanted"
      pid_alive "$TP" || { start_bg "$TP" ${MITT_AWG_WRAP:-} "$(module_bin amneziawg)" -f "$TD"; awg_setup "$n"; }
    else
      touch "$STATE/$TP.wanted"
      pid_alive "$TP" || start_bg "$TP" ${MITT_TT_WRAP:-} "$BIN/trusttunnel_client" -c "$(tt_config "$n")"
    fi
    started="$started $n"
  done
  # TUN должен быть поднят и с адресом до apply: маршрут таблицы 3100+n ссылается на него
  for n in $started; do ctl wait 15000 tun-up "mitt$n"; done
  # Telegram через WebSocket — из модуля tgws в RAM, после туннелей (запасной путь — через TUN). Модуля нет — не
  # запускается: mi-tt-admin видит, что порт не слушается, и применяет правила Telegram запасным путём
  if [ -f "$RENDER/tgws.args" ]; then
    if [ -x "$(module_bin tgws)" ]; then
      touch "$STATE/tgws.wanted"
      # shellcheck disable=SC2046
      pid_alive tgws || start_bg tgws ${MITT_TGWS_WRAP:-} "$(module_bin tgws)" $(cat "$RENDER/tgws.args") --status "$STATE/tgws.json"
      ctl wait 3000 ok -- sh -c 'grep -q ":480B 00000000:0000 0A" /proc/net/tcp'
    else
      mlog "Telegram через WebSocket: модуль tgws недоступен — Telegram идёт запасным путём"
    fi
  fi
  if [ -f "$RENDER/nfqws2.args" ]; then
    touch "$STATE/nfqws2.wanted"
    # аргументы по одному в строке, без пробелов (формирует рендер)
    # shellcheck disable=SC2046
    pid_alive nfqws2 || { zapret_readable; start_bg nfqws2 ${MITT_NFQWS_WRAP:-} "$BIN/nfqws2" $(cat "$RENDER/nfqws2.args"); }
  fi
  return 0
}
dns_sync() { # dnsmasq: наш файл в активном conf-dir стока (/tmp/dnsmasq.d), перезапуск только при изменении
  local d="$R/tmp/dnsmasq.d" want="$RENDER/dnsmasq-mitt.conf"
  mkdir -p "$d"
  if [ -f "$want" ]; then
    cmp -s "$want" "$d/mitt.conf" && return 0
    cp "$want" "$d/mitt.conf.t" && mv -f "$d/mitt.conf.t" "$d/mitt.conf"
  else
    [ -f "$d/mitt.conf" ] || return 0
    rm -f "$d/mitt.conf"
  fi
  ${MITT_DNSMASQ_RESTART:-/etc/init.d/dnsmasq restart} >>"$LOG/dnsmasq-restart.log" 2>&1
  mlog "dnsmasq: файл mi-lumruri обновлён, служба перезапущена"
}
same_render() {
  { [ ! -e "$RENDER.prev/$1" ] && [ ! -e "$RENDER/$1" ]; } || cmp -s "$RENDER.prev/$1" "$RENDER/$1"
}
same_client() {
  same_render "$1" && return 0
  [ -s "$RENDER.prev/$1" ] && [ -s "$RENDER/$1" ] || return 1
  # Адреса после первого — изученные резервные IP для следующего запуска.
  # При их появлении текущая сессия сохраняется. Сравнение внутри ash, без файлов.
  local pattern='s/^\(addresses = \["[^"]*"\), .*\]$/\1]/'
  [ "$(sed "$pattern" "$RENDER.prev/$1")" = "$(sed "$pattern" "$RENDER/$1")" ]
}
# До остановки смотрим старый список: он включает удалённые и сменившие тип профили.
stop_changed() {
  local n dev profile engine dir proc pair file
  if [ -f "$RENDER.prev/tunnels.list" ]; then
    while read -r n dev profile engine; do
      dir=""; [ "$n" = 0 ] || dir="tun$n/"
      if grep -Fqx "$n $dev $profile $engine" "$RENDER/tunnels.list" 2>/dev/null &&
         same_client "${dir}client.toml" && same_render "${dir}client-backup.toml" &&
         same_render "${dir}sing-box.json" && same_render "${dir}awg.uapi" && same_render "${dir}awg.addr"; then
        continue
      fi
      case "$engine" in
        amneziawg) proc="awg$n";;
        sing-box) proc="singbox$n";;
        *) proc="trusttunnel$n"; [ "$n" != 0 ] || proc=trusttunnel;;
      esac
      rm -f "$STATE/$proc.wanted"
      pid_stop "$proc"
      ctl wait 10000 tun-gone "$dev"
      rm -f "$STATE/${dir}tunnel.json" "$STATE/${dir}endpoint" "$STATE/${dir}fastest.json" "$STATE/${dir}watch.json" "$STATE/${dir}quality.json"
    done <"$RENDER.prev/tunnels.list"
  fi
  for pair in dnsproxy:dns-proxy dnstunnel:dns-tunnel tgws:tgws nfqws2:nfqws2; do
    proc="${pair%:*}"; file="${pair#*:}.args"
    same_render "$file" && continue
    rm -f "$STATE/$proc.wanted"; pid_stop "$proc"
  done
}
full_cycle() { # full_cycle <причина>
  if render_now; then
    # Удалить устаревшие назначения после отключения резерва, сервиса или VPN.
    if [ -f "$MI_TT_ZFALLBACK" ]; then
      grep -Fx -f "$RENDER/zapret-watch" "$MI_TT_ZFALLBACK" >"$MI_TT_ZFALLBACK.keep" || :
      mv -f "$MI_TT_ZFALLBACK.keep" "$MI_TT_ZFALLBACK"
    fi
    if [ "$1" = panel-request ] && [ -d "$RENDER.prev" ]; then stop_changed; else engines_stop; fi
    engines_start
    if admin_apply "$1"; then
      ecm_sync full
      echo full >"$STATE/protection"
      if [ -s "$MI_TT_ZFALLBACK" ]; then cp "$MI_TT_ZFALLBACK" "$STATE/zapret-vpn.txt"; else rm -f "$STATE/zapret-vpn.txt"; fi
     else ecm_sync guard; admin_apply "$1-guard" --guard-only && echo guard >"$STATE/protection"; fi
    # dnsmasq — после применения: наборы ipset, в которые он заносит адреса доменов, к этому моменту уже созданы
    dns_sync
  else
    mlog "$1: render не прошёл, действует прежняя политика"
  fi
  status_write
}

# подбор Zapret, оборванный остановкой или перезагрузкой: прежние стратегии — до первого рендера (попытка при запуске
# всегда; в цикле — не больше трёх)
rm -f "$ZT_RETRY"; zt_recover
devices_prepare
# модули: каталог для панели и распаковка установленных в RAM (до первого рендера и запуска программ туннелей)
modules_prepare
autostart_heal; AS_LAST=$(date +%s)
full_cycle start
while [ -f "$STATE/service.wanted" ]; do
  sleep "$INTERVAL"
  if [ -f "$STATE/apply.request" ]; then
    rm -f "$STATE/apply.request"; full_cycle panel-request; continue
  fi
  if [ -f "$STATE/restart.request" ]; then
    rm -f "$STATE/restart.request"; mlog "перезапуск по заявке панели"; full_cycle panel-restart; continue
  fi
  # диагностика — в фоне, одна одновременно: только чтение и пробные запросы, итог в $STATE/diag
  if [ -f "$STATE/diag.request" ] && ! pid_alive diag; then
    mv -f "$STATE/diag.request" "$STATE/diag.request.run"; start_bg diag sh "$SCR/mitt-diag.sh"
  fi
  webdav_restore
  # установка и удаление модуля — в фоне, одно одновременно (итог в $STATE/module.json)
  if [ -f "$STATE/module.request" ] && ! pid_alive module; then
    mv -f "$STATE/module.request" "$STATE/module.request.run"; start_bg module sh "$SCR/mitt-module.sh"
  fi
  # замер скорости — в фоне, один одновременно (итог в $STATE/speed.json)
  if [ -f "$STATE/speed.request.run" ] && ! pid_alive speed && ! pid_alive speed-worker; then
    pid_stop bench
    rm -f "$STATE/bench-client.toml" "$STATE/speed.request.run" "$STATE/speed.json"
    mlog "прерванный замер сброшен"
  fi
  if [ -f "$STATE/speed.request" ] && ! pid_alive speed && ! pid_alive speed-worker; then
    mv -f "$STATE/speed.request" "$STATE/speed.request.run"; start_bg speed sh "$SCR/mitt-speed.sh"
  fi
  # обновление из релизов GitHub — в фоне, одно одновременно (проверка или установка; итог в $STATE/update.json)
  if [ -f "$STATE/update.request" ] && ! pid_alive update; then
    mv -f "$STATE/update.request" "$STATE/update.request.run"; start_bg update sh "$SCR/mitt-update.sh"
  fi
  # проверка новой версии пакета по расписанию (только проверка; итог — update.json и уведомление)
  if ! pid_alive update && [ ! -f "$STATE/update.request" ] && update_check_due; then
    date +%s >"$ETC/update-check.last" 2>/dev/null
    printf '{"action":"check","auto":true}' >"$STATE/update.request.run"; start_bg update sh "$SCR/mitt-update.sh"
  fi
  # подбор стратегии Zapret — в фоне, один одновременно (заявку повторного нажатия панель не ставит, пока идёт подбор);
  # сценарий умер без итога (KILL, сбой) — вернуть прежние стратегии и пометить подбор failed
  pid_alive zapret-test || zt_service_recover
  if [ -f "$STATE/zapret-test.request" ] && ! pid_alive zapret-test; then
    mode=quick
    grep -q '"mode": *"catalog"' "$STATE/zapret-test.request" && mode=catalog
    rm -f "$STATE/zapret-test.request"
    pid_alive zapret-test || { start_bg zapret-test sh "$SCR/mitt-zapret-test.sh" "$mode"; mlog "подбор стратегии Zapret запущен"; }
  elif ! pid_alive zapret-test && zt_check_due; then
    # автопроверка: тот же подбор, новый способ применяется, только если он лучше действующего
    date +%s >"$ETC/zapret-check.last" 2>/dev/null
    start_bg zapret-test sh "$SCR/mitt-zapret-test.sh"; mlog "автопроверка способа Zapret запущена"
  fi
  # Фоновая проверка и подбор используют одну и ту же очередь, строго по очереди.
  if ! pid_alive zapret-test && [ -f "$RENDER/nfqws2.args" ] && grep -q '[a-z]' "$RENDER/zapret-watch" 2>/dev/null; then
    now="$(date +%s)"
    if [ "$now" -ge "${watch_next:-0}" ]; then
      watch_next=$((now + 180))
      start_bg zapret-test sh "$SCR/mitt-zapret-test.sh" watch
    fi
  fi
  # готовые списки: проверка обновлений в фоне — раз в сутки и по заявке панели (цикл службы не ждёт загрузку)
  if [ -f "$STATE/lists-update.request" ] || lists_due; then
    # идущая проверка: заявка остаётся до следующего прохода
    # кнопка «Обновить» обновляет и список рекламы: сброс его отсрочки
    pid_alive lists-update || { [ -f "$STATE/lists-update.request" ] && rm -f "$STATE/adblock-next"; rm -f "$STATE/lists-update.request"
      start_bg lists-update sh "$SCR/mitt-lists.sh" update; mlog "проверка обновлений списков запущена"
      # подписка TrustTunnel — по тому же расписанию (если ссылка задана; иначе сценарий сразу выходит)
      pid_alive sub || start_bg sub sh "$SCR/mitt-sub.sh"; }
  fi
  # подписка по кнопке панели
  if [ -f "$STATE/sub-update.request" ] && ! pid_alive sub; then
    mv -f "$STATE/sub-update.request" "$STATE/sub-update.request.run"; start_bg sub sh "$SCR/mitt-sub.sh"
  fi
  # список рекламы: по расписанию списков сайтов, по кнопке «Обновить» и при смене ссылки — в фоне
  if ! pid_alive adblock-update && adblock_due; then
    start_bg adblock-update sh "$SCR/mitt-adblock.sh"
  fi
  for e in $(tun_procs) nfqws2 dnsproxy dnstunnel tgws; do
    if [ -f "$STATE/$e.wanted" ] && ! pid_alive "$e"; then
      mlog "движок $e завершился — перезапуск"
      # время перезапусков — для диагностики (падения по кругу за последние минуты), последние 50
      echo "$(date +%s) $e" >>"$STATE/restarts"; tail -n 50 "$STATE/restarts" >"$STATE/restarts.t" && mv -f "$STATE/restarts.t" "$STATE/restarts"
      engines_start
      if admin_apply "$e-restart"; then echo full >"$STATE/protection"; ecm_sync full
      else ecm_sync guard; fi
      status_write; break
    fi
  done
  CHECKS=0
  for check in "$STATE/check.pid" "$STATE"/tun*/check.pid; do
    [ -s "$check" ] || continue
    read -r worker rest <"$check"
    if kill -0 "$worker" 2>/dev/null; then CHECKS=$((CHECKS + 1)); fi
  done
  for n in $(tun_nums); do
    tun_ctx "$n"
    # запасной IP сервера-домена для следующего запуска клиента (см. server_addr_learn)
    pid_alive "$TP" && server_addr_learn "$n"
    # сторож, запасной сервер и выбор по задержке (решения — mi-tt-ctl tunnel; клиент перезапустит цикл выше)
    [ -f "$STATE/$TP.wanted" ] && pid_alive "$TP" && tunnel_tick "$n" async
    # уведомления о состоянии туннеля
    tunnel_track "$n"
  done
  # полное применение не прошло (туннель не успел подняться) и действует только защита: повтор, когда все TUN
  # готовы, не чаще раза в минуту
  if [ "$(cat "$STATE/protection" 2>/dev/null)" = guard ] && tuns_ready; then
    now=$(date +%s); last=$(cat "$STATE/guard-retry" 2>/dev/null || echo 0)
    if [ $((now - last)) -ge 60 ] || [ "$now" -lt "$last" ]; then
      echo "$now" >"$STATE/guard-retry"
      admin_apply tun-ready && echo full >"$STATE/protection"
    fi
  fi
  # серверы, TUN которых при применении не было: когда хотя бы один поднялся — доприменить (не чаще раза в минуту)
  if [ -s "$STATE/tun-down" ]; then
    up=""; for n in $(cat "$STATE/tun-down"); do tun_ready "mitt$n" && up=1; done
    now=$(date +%s); last=$(cat "$STATE/tun-down-retry" 2>/dev/null || echo 0)
    if [ -n "$up" ] && { [ $((now - last)) -ge 60 ] || [ "$now" -lt "$last" ]; }; then
      echo "$now" >"$STATE/tun-down-retry"; admin_apply tun-up && echo full >"$STATE/protection"
    fi
  fi
  # уведомления: состояние туннеля и отправка очереди; статистика трафика
  modules_watch; notify_flush; stats_sample; names_scan; storage_scan
  # автозапуск: запись в firewall могли снять (сброс, прошивка, штатный интерфейс) — раз в 10 минут
  now=$(date +%s)
  if [ $((now - ${AS_LAST:-0})) -ge "${MITT_AUTOSTART_CHECK:-600}" ] || [ "$now" -lt "${AS_LAST:-0}" ]; then AS_LAST=$now; autostart_heal; fi
  status_write
done
ecm_restore
mlog "служба остановлена"
