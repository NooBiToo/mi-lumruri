#!/bin/sh
# mi-lumruri: подбор стратегии Zapret одной кнопкой (заявка панели zapret-test.request, запускает служба в фоне).
# Проверка идёт в стороне от клиентов: отдельный nfqws2 на очереди 201, запросы curl стока с портов 61000–61099
# (план mi-tt-admin отправляет в очередь 201 TCP 80/443 и UDP 443 с этих портов). Сначала контроль без Zapret,
# затем каждая стратегия; лучшая применяется, только если открыла больше контроля, и перепроверяется (хуже — откат).
# Флаг $STATE/zapret-test.stop прерывает подбор; при прерывании прежние стратегии возвращаются (метка отката в $ETC —
# её разбирают и служба, и следующий подбор, если сценарий убит). Итог — $STATE/zapret-test.json.
D="$(cd "$(dirname "$0")" && pwd)"
. "$D/mitt-lib.sh"
CURL="${MITT_CURL:-curl}"
NFQ="${MITT_NFQWS:-$BIN/nfqws2}"
TARGETS="${MITT_ZAPRET_TARGETS:-$D/zapret-targets.txt}"
SETTLE="${MITT_ZT_SETTLE:-1}"     # секунд на запуск nfqws2 до первых запросов
APPLY_WAIT="${MITT_ZT_APPLY_WAIT:-60}"  # секунд ожидания, пока служба примет заявку на применение
SPORTS=61000-61099                # = plan::ZAPRET_TEST_SPORTS
OUT="$STATE/zapret-test.json"; STOP="$STATE/zapret-test.stop"; W="$RUN/zapret-test"; CFG="$ETC/config.json"

MODE="${1:-quick}"
mkdir -p "$STATE" "$LOG"
lock_take zapret-test 1 || { mlog "подбор Zapret уже идёт"; exit 0; }
# остаток прерванного подбора (метка отката) — сначала вернуть прежние стратегии; не вышло — нового подбора нет
zt_recover || { lock_drop zapret-test; exit 1; }
STARTED="$(date +%s)"; DONE=0; TOTAL=0; CUR=""; CTRL_N=0; NT=0; BEST_ID=""; BEST_N=0; APPLIED=false; GEN_APPLIED=false; YT=null; FINAL=""; DISCORD=null; VIDEO=null; QUIC=null; RESULTS=""; MEDIA=""
rm -f "$STOP"; rm -rf "$W"; mkdir -p "$W"

st() { # st <running|done|failed> <сообщение>; pid — по нему панель узнаёт, что сценарий ещё жив. general — применена ли
# стратегия для всех сайтов (best — лучший результат прохода, даже если он не применён); youtube — применённая для YouTube.
  local fin=null best=null
  [ "$1" = running ] || fin="$(date +%s)"
  [ -n "$BEST_ID" ] && best="{\"id\":\"$BEST_ID\",\"opened\":$BEST_N}"
  printf '{"state":"%s","pid":%s,"started":%s,"finished":%s,"progress":{"done":%s,"total":%s,"current":"%s"},"control":{"opened":%s,"total":%s},"best":%s,"general":%s,"youtube":%s,"discord":%s,"video":%s,"quic":%s,"checks":{%s},"applied":%s,"message":"%s"}\n' \
    "$1" "$$" "$STARTED" "$fin" "$DONE" "$TOTAL" "$CUR" "$CTRL_N" "$NT" "$best" "$GEN_APPLIED" "$YT" "$DISCORD" "$VIDEO" "$QUIC" "$RESULTS" "$APPLIED" "$2" >"$OUT.t" && mv -f "$OUT.t" "$OUT"
  [ "$1" = running ] || FINAL="$1"
}
nfq_stop() {
  [ -f "$STATE/zapret-nfqws.pid" ] || return 0
  local p; p="$(cat "$STATE/zapret-nfqws.pid")"
  kill "$p" 2>/dev/null; usleep 200000; kill -9 "$p" 2>/dev/null; rm -f "$STATE/zapret-nfqws.pid"
}
# Конец без итога (флаг stop, сигнал, ошибка): прежние стратегии по метке отката, состояние failed.
abort() { # abort <сообщение>
  nfq_stop
  if zt_undo; then APPLIED=false; st failed "$1"
  else APPLIED=true; st failed "$1; не удалось вернуть прежний способ ($ZT_LEFT_TXT)"; fi
}
trap '[ -n "$FINAL" ] || abort "Подбор завершился с ошибкой; прежние настройки восстановлены"; nfq_stop; rm -rf "$W"; lock_drop zapret-test' EXIT
trap '[ -n "$FINAL" ] || abort "Подбор остановлен; прежние настройки восстановлены"; exit 1' INT TERM
stopped() { abort "Подбор прерван; настройки не изменены"; mlog "подбор Zapret прерван"; exit 0; }

group() {
  case "$1" in
    quic:*) echo quic;;
    media) echo video;;
    *discord*) echo discord;;
    *youtube*|*googlevideo*|*ytimg*) echo yt;;
    *) echo all;;
  esac
}

# Успех QUIC означает, что действительно завершилось рукопожатие h3 с проверкой сертификата.
# Проверка видео требует байты медиапотока. HTML, редиректы и generate_204 не подходят.
# IPv6 проверяем только при наличии прямого маршрута и AAAA у цели.
# На один адрес сайта считаем один результат. Если доступны оба семейства, должны пройти обе пробы.
FAMILY=4
if grep -q '"v6_rules"' "$RENDER/policy.json" 2>/dev/null && ip -6 route show default 2>/dev/null | grep -q '^default'; then
  if ip -4 route show default 2>/dev/null | grep -q '^default'; then FAMILY=both; else FAMILY=6; fi
fi
probe() {
  local host="$1" v4 v6 child result
  case "$FAMILY" in
    4|6) probe_one "$1" "$FAMILY"; return;;
  esac
  [ "$host" != media ] || host="$MEDIA"
  host="${host#quic:}"; host="${host#*://}"; host="${host%%/*}"
  if ! nslookup "$host" 127.0.0.1 2>/dev/null | awk '/^Name:/{f=1} f && /^Address / && $3 ~ /:/{ok=1} f && /^Address: / && $2 ~ /:/{ok=1} END{exit !ok}'; then
    probe_one "$1" 4; return
  fi
  result="$W/probe6-$i"
  probe_one "$1" 6 >"$result" &
  child=$!
  v4="$(probe_one "$1" 4)"
  wait "$child"
  v6="$(cat "$result")"; rm -f "$result"
  if [ "${v4%% *}" != 1 ] || [ "${v6%% *}" != 1 ]; then echo 0
  elif [ "${v6#* }" -gt "${v4#* }" ]; then echo "$v6"
  else echo "$v4"; fi
}

special_probe() {
  local r
  case "$1" in
    quic:*) "$BIN/quic-probe" "${1#quic:}" >/dev/null 2>&1 && echo 1 || echo 0;;
    media)
      r="$("$CURL" "-$MITT_PROBE_FAMILY" -gs --local-port "$SPORTS" --max-time 10 --max-filesize 131072 -r 0-65535 -o /dev/null -w '%{http_code} %{size_download} %{content_type}' "$MEDIA" 2>/dev/null)" || { echo 0; return; }
      set -- $r
      case "$1:$3" in 20[06]:video/*) [ "${2%.*}" -ge 32768 ] && { echo 1; return; };; esac
      echo 0;;
  esac
}

# Одна цель → «1» (открыта) или «0». Открыта: curl завершился без ошибки и код ответа не 000 и не 451.
# Ответ, оборванный на 16–20 КБ (блокировка по объёму), — ошибка curl (сброс или тайм-аут), то есть закрыта.
# Range 0–65535: порог 16–20 КБ перекрыт, а большая страница на медленной связи не становится «закрытой».
probe_one() {
  local r rc n=0 url="$1" MITT_PROBE_FAMILY="$2"
  export MITT_PROBE_FAMILY
  case "$1" in
    quic:*|media) special_probe "$1"; return;;
    https://discord.com/api/*|https://gateway.discord.gg/*)
      local mode=discord-api ms
      case "$1" in https://gateway.discord.gg/*) mode=discord-gateway;; esac
      ms="$("$BIN/quic-probe" "$mode" 2>/dev/null)" || { echo 0; return; }
      case "$ms" in ''|*[!0-9]*|??????*) echo 0;; *) echo "1 $ms";; esac
      return;;
  esac
  while :; do
    r="$("$CURL" "-$MITT_PROBE_FAMILY" -k -s -r 0-65535 -o /dev/null --local-port "$SPORTS" --max-time 10 -w '%{http_code} %{size_download}' "$1" 2>/dev/null)"; rc=$?
    # 45 — не удалось занять порт диапазона (все в TIME_WAIT): подождать и повторить
    [ "$rc" -eq 45 ] && [ "$n" -lt 5 ] || break
    n=$((n + 1)); sleep 2
  done
  set -- $r
  case "$url" in
    *generate_204) [ "$rc" = 0 ] && [ "$1" = 204 ] && echo 1 || echo 0; return;;
    *ytimg*|*www.youtube.com/*)
      [ "$rc" = 0 ] && [ "$1" = 200 ] && [ "${2%.*}" -gt 0 ] && echo 1 || echo 0; return;;
  esac
  if [ "$rc" -eq 0 ] && [ "${1:-000}" != 000 ] && [ "$1" != 451 ]; then echo 1; else echo 0; fi
}

# Проверка целей по 4 параллельно. measure <all|yt>: RES="<открыто required> <открыто optional>".
# Код 1 — прерывание (флаг stop). После каждой четвёрки файл состояния обновляется (признак жизни для панели).
measure() {
  local i=0 kind url pids="" f rq=0 op=0 ok label ms
  LATENCY=0
  NEED=0; PARTS=""
  rm -rf "$W/p"; mkdir -p "$W/p"
  while read -r kind url; do
    case "$kind" in required|optional) ;; *) continue;; esac
    [ "$(group "$url")" = "$1" ] || continue
    [ "$kind" = required ] && NEED=$((NEED + 1))
    label=other
    case "$url" in
      https://www.youtube.com/*) label=home;;
      https://youtubei.googleapis.com/*) label=api;;
      https://i.ytimg.com/*) label=images;;
      https://redirector.googlevideo.com/*) label=cdn;;
      https://discord.com/api/*) label=discordApi;;
      https://gateway.discord.gg/*) label=gateway;;
    esac
    i=$((i + 1))
    (trap - EXIT INT TERM; echo "$kind $label $(probe "$url")" >"$W/p/$i") &
    pids="$pids $!"
    if [ $((i % 4)) -eq 0 ]; then wait $pids; pids=""; [ -f "$STOP" ] && return 1; touch "$OUT"; fi
  done <"$TARGETS"
  [ -z "$pids" ] || wait $pids
  [ -f "$STOP" ] && return 1
  for f in "$W"/p/*; do
    [ -f "$f" ] || continue
    read -r kind label ok ms <"$f"
    [ "$label" = other ] || PARTS="$PARTS,\"$label\":$ok"
    [ "$ok" = 1 ] || continue
    if [ "$kind" = required ] && [ -n "$ms" ] && [ "$ms" -gt "$LATENCY" ]; then LATENCY="$ms"; fi
    if [ "$kind" = required ]; then rq=$((rq + 1)); else op=$((op + 1)); fi
  done
  [ "$rq" = "$NEED" ] || LATENCY=0
  if [ "$1" = discord ] && [ "$LATENCY" -gt 0 ]; then PARTS="$PARTS,\"discordReadyMs\":$LATENCY"; fi
  RES="$rq $op"
}
score() { echo $(($1 * 1000 + $2)); }   # больше required важнее любого числа optional
opened() { echo $(($1 + $2)); }

# Стратегия на очереди 201: RES как у measure; пусто — nfqws2 не запустился. Код 1 — прерывание.
try() { # try <id> <all|yt>
  local args
  RES=""
  if [ "$1" = active ]; then args="$(ctl zapret-active "$CFG")"; else args="$(ctl zapret-args "$1")"; fi
  [ -n "$args" ] || { mlog "подбор Zapret: нет аргументов для $1"; return 0; }
  # аргументы по одному в строке, без пробелов (каталог стратегий)
  # shellcheck disable=SC2086
  zapret_readable
  start_bg zapret-nfqws ${MITT_NFQWS_WRAP:-} "$NFQ" $args
  sleep "$SETTLE"
  if ! pid_alive zapret-nfqws; then mlog "подбор Zapret: nfqws2 со стратегией $1 не запустился"; nfq_stop; return 0; fi
  if [ "$2" = discover ]; then
    local discover=4
    [ "$FAMILY" != 6 ] || discover=6
    "$CURL" "-$discover" -fs --max-time 10 --max-filesize 3145728 --local-port "$SPORTS" -o "$W/watch" 'https://www.youtube.com/watch?v=jNQXAC9IVRw' && MEDIA="$(ctl zapret-video "$W/watch")"
    rm -f "$W/watch"
    nfq_stop; return 0
  fi
  measure "$2"; local rc=$?
  pid_alive zapret-nfqws || RES=""
  nfq_stop
  return $rc
}

# Выбор до подбора: к нему возвращает откат. Строка «вид прежний-id новый-id» попадает в метку до смены стратегии.
ORIG="$(ctl zapret-get "$CFG")" || { st failed "Настройки не прочитаны"; exit 1; }
orig() { echo "$ORIG" | sed -n "s/^$1 //p"; }
set_choice() { # set_choice <general|youtube> <id>: смена и заявка на применение
  local o
  # без записанной метки стратегию не меняем: иначе её некому будет вернуть
  if ! grep -q "^$1 " "$ZT_ROLLBACK" 2>/dev/null; then
    { echo "$1 $(orig "$1") $2" >>"$ZT_ROLLBACK"; } 2>/dev/null || { mlog "подбор Zapret: метка отката не записана — $1 не меняется"; return 1; }
  fi
  o="$(zt_set "$1" "$2")" || { mlog "подбор Zapret: zapret-set $1 $2 не прошёл: $(echo "$o" | tr '\n' ' ' | cut -c1-300)"; return 1; }
  zt_apply_request
  mlog "подбор Zapret: $1 = $2 (было $(orig "$1"))"
}
apply_wait() { # служба приняла заявку (файл заявки исчез), не дольше APPLY_WAIT секунд
  local i=0
  while [ -f "$STATE/apply.request" ] && [ "$i" -lt "$APPLY_WAIT" ]; do sleep 1; i=$((i + 1)); [ -f "$STOP" ] && stopped; done
}

# pass <all|yt>: все стратегии из IDS → BEST_P, BEST_PS, BEST_PN; оценки — S_<id>
pass() {
  local id s
  BEST_P=""; BEST_PS=-1; BEST_PN=0; BEST_MS=0
  for id in $IDS; do
    CUR="$id"; st running "Проверка стратегии $id"
    try "$id" "$1" || stopped
    DONE=$((DONE + 1))
    [ -n "$RES" ] || continue
    s="$(score $RES)"; eval "S_$id=$s"
    if [ "$s" -gt "$BEST_PS" ] || { [ "$s" = "$BEST_PS" ] && [ "$LATENCY" -gt 0 ] && [ "$LATENCY" -lt "$BEST_MS" ]; }; then
      BEST_P="$id"; BEST_PS="$s"; BEST_PN="$(opened $RES)"; BEST_MS="$LATENCY"
    fi
  done
}

# apply_best <general|youtube> <all|yt> <контроль score>: применить BEST_P, перепроверить, при ухудшении — вернуть прежнюю.
# Сообщения в zapret-test.json — без id стратегий (их видит пользователь), id — в журнале.
# Код 0 — применено и подтверждено. Прежнюю вернуть не удалось — подбор завершается failed (applied=true).
# Only replace a working Discord strategy on a repeatable, substantial speedup.
faster() {
  [ "$1" -gt 0 ] && [ "$2" -gt 0 ] && [ $(($1 + 150)) -le "$2" ] && [ $(($1 * 5)) -le $(($2 * 4)) ]
}
apply_best() {
  local s prev_s prev
  [ -n "$BEST_P" ] || return 1
  prev="$(orig "$1")"
  [ "$prev" != "$BEST_P" ] || return 1
  if [ "$BEST_PS" -le "$3" ]; then
    [ "$1" = discord ] && [ "$BEST_PS" = "$3" ] && faster "$BEST_MS" "$4" || return 1
    # Confirm the tie breaker before changing a functioning configuration.
    try "$BEST_P" "$2" || stopped
    [ -n "$RES" ] && [ "$(score $RES)" -ge "$BEST_PS" ] && faster "$LATENCY" "$4" || return 1
  fi
  prev_s="$(eval "echo \${S_$prev:-}")"
  [ -z "$prev_s" ] || [ "$BEST_PS" -gt "$prev_s" ] || { [ "$1" = discord ] && [ "$BEST_PS" = "$prev_s" ] && faster "$BEST_MS" "$4"; } || return 1
  set_choice "$1" "$BEST_P" || return 1
  APPLIED=true
  CUR="$BEST_P"; st running "Повторная проверка стратегии $BEST_P"
  apply_wait
  try "$BEST_P" "$2" || stopped
  s=-1; [ -n "$RES" ] && s="$(score $RES)"
  prev_s="$(eval "echo \${S_$prev:-}")"
  if [ "$s" -lt "$BEST_PS" ] || [ "$s" -lt "$3" ] || { [ "$s" = "$3" ] && ! faster "$LATENCY" "$4"; } || { [ -n "$prev_s" ] && [ "$s" -lt "$prev_s" ]; }; then
    mlog "подбор Zapret: $BEST_P при повторной проверке хуже — возврат к $prev"
    if ! zt_set "$1" "$prev" >/dev/null; then
      mlog "подбор Zapret: вернуть $1 = $prev не удалось; действует $BEST_P"
      st failed "Найденный способ при повторной проверке оказался хуже, но вернуть прежний не удалось; действует найденный"; exit 1
    fi
    grep -v "^$1 " "$ZT_ROLLBACK" >"$ZT_ROLLBACK.t"; mv -f "$ZT_ROLLBACK.t" "$ZT_ROLLBACK"; [ -s "$ZT_ROLLBACK" ] || rm -f "$ZT_ROLLBACK"
    zt_apply_request; APPLIED=false; return 1
  fi
  return 0
}

# Каталог подписан тем же ключом, что пакет. До атомарной замены проверяем
# совместимость, ревизию и запуск активного набора с файлами этой версии.
if [ "$MODE" = catalog ]; then
  CUR=catalog; st running "Обновление каталога Zapret"
  file="$W/zapret-v1.catalog"
  url="https://github.com/NooBiToo/mi-lumruri/releases/latest/download/zapret-v1.catalog"
  if "$CURL" -fsSL --proto '=https' --proto-redir '=https' --max-time 45 --max-filesize 262144 -o "$file" "$url" &&
     rev="$(ctl zapret-catalog "$file" "$MI_TT_ZKEY")" &&
     args="$(MI_TT_ZCAT="$file" ctl zapret-active "$CFG")" &&
     "$NFQ" --dry-run $args >/dev/null 2>&1 &&
     cp "$file" "$MI_TT_ZCAT.new" && mv -f "$MI_TT_ZCAT.new" "$MI_TT_ZCAT"; then
    echo "$rev" >"$STATE/zapret-catalog.txt"
    zt_apply_request
    st done "Каталог Zapret обновлён"
  else
    rm -f "$MI_TT_ZCAT.new"
    st failed "Каталог не загружен или не прошёл проверку"
  fi
  exit 0
fi

if [ "$MODE" = watch ]; then
  # Фоновая проверка не заменяет результат ручного подбора и не пишет настройки.
  FINAL=watch
  trap 'exit 1' INT TERM
  [ -f "$RENDER/nfqws2.args" ] || exit 0
  next="$W/next"; : >"$next"
  for svc in discord youtube; do
    grep -qx "$svc" "$RENDER/zapret-watch" || continue
    grp=discord; [ "$svc" = youtube ] && grp=yt
    on=0; grep -qx "$svc" "$MI_TT_ZFALLBACK" 2>/dev/null && on=1
    try active "$grp" || exit 0
    [ -n "$RES" ] || exit 0
    set -- $RES
    want="$NEED"
    [ "$want" -gt 0 ] || exit 0
    bad=0; [ "$1" -lt "$want" ] && bad=1
    count="$RUN/zapret-$svc.count"
    if [ "$bad" = "$on" ]; then rm -f "$count"
    elif [ -f "$count" ] && [ "$(cat "$count")" = "$bad" ]; then
      on="$bad"; rm -f "$count"
    else echo "$bad" >"$count"; fi
    [ "$on" = 0 ] || echo "$svc" >>"$next"
  done
  if [ "$(cat "$next")" != "$(cat "$MI_TT_ZFALLBACK" 2>/dev/null)" ]; then
    mv -f "$next" "$MI_TT_ZFALLBACK" && zt_apply_request
  fi
  exit 0
fi

[ -f "$RENDER/nfqws2.args" ] || { st failed "Zapret не включён: подбор работает при «Напрямую с обходом блокировок (Zapret)»"; exit 0; }
# У всех проходов свой контроль. Ни общий CDN, ни другой сервис не могут
# улучшить балл кандидата. Для активного режима повторяем ту же пробу.
NT=0; NY=0; ND=0; NQ=0; NV=0
while read -r kind url; do
  case "$kind" in required|optional) ;; *) continue;; esac
  case "$(group "$url")" in
    yt) NY=$((NY + 1));; discord) ND=$((ND + 1));; quic) NQ=$((NQ + 1));;
    video) NV=1;; all) NT=$((NT + 1));;
  esac
done <"$TARGETS"
[ $((NT+NY+ND+NQ+NV)) -gt 0 ] || { st failed "Нет целей проверки"; exit 1; }
TOTAL=1; CUR=control; st running "Проверка без Zapret"
GEN=""; CHANGED=""
run_group() {
  local field="$1" grp="$2" num="$3" baseline base_ms ctrl current result item opened_n parts
  [ "$num" -gt 0 ] || return 0
  CUR=control; st running "Проверка без Zapret"
  measure "$grp" || stopped
  base_ms="$LATENCY"; baseline="$(score $RES)"; ctrl="$(opened $RES)"
  if [ "$field" = general ]; then CTRL_N="$ctrl"; fi
  current="$ctrl"
  if [ "${MITT_ZT_COMPARE:-1}" = 1 ]; then
    try active "$grp" || stopped
    [ -n "$RES" ] || { abort "Действующий способ не запустился"; exit 1; }
    current="$(opened $RES)"
    if [ "$(score $RES)" -gt "$baseline" ] || { [ "$(score $RES)" = "$baseline" ] && [ "$LATENCY" -lt "$base_ms" ]; }; then
      baseline="$(score $RES)"; base_ms="$LATENCY"
    fi
  fi
  opened_n="$current"; parts="$PARTS"
  if [ "$field" = general ] || [ "$current" -lt "$num" ] || { [ "$field" = discord ] && [ "$LATENCY" -ge 1000 ]; }; then
    IDS="$(ctl zapret-list "$field")"
    TOTAL=$((TOTAL + $(echo $IDS | wc -w)))
    pass "$grp"
    if [ "$field" = general ]; then BEST_ID="$BEST_P"; BEST_N="$BEST_PN"; fi
    if apply_best "$field" "$grp" "$baseline" "$base_ms"; then
      opened_n="$BEST_PN"; parts="$PARTS"
      CHANGED="$CHANGED $field"
      result="$(printf '{"id":"%s","opened":%s,"total":%s,"control":%s}' "$BEST_P" "$BEST_PN" "$num" "$ctrl")"
      case "$field" in
        general) GEN="$BEST_P"; GEN_APPLIED=true;;
        youtube) YT="$result";; discord) DISCORD="$result";; video) VIDEO="$result";; quic) QUIC="$result";;
      esac
    fi
  fi
  item="$(printf '"%s":{"opened":%s,"total":%s,"control":%s}' "$field" "$opened_n" "$num" "$ctrl")"
  RESULTS="${RESULTS:+$RESULTS,}$item$parts"
}
DONE=1
run_group general all "$NT"
run_group discord discord "$ND"
run_group youtube yt "$NY"
if [ "$NV" = 1 ]; then
  if [ -f "$RUN/zapret-video.url" ]; then MEDIA="$(ctl zapret-video "$RUN/zapret-video.url")"; fi
  [ -n "$MEDIA" ] || try active discover
  if [ -n "$MEDIA" ]; then run_group video video 1
  else RESULTS="${RESULTS:+$RESULTS,}\"video\":null"; fi
fi
if [ "$NQ" -gt 0 ]; then
  if [ -x "$BIN/quic-probe" ]; then run_group quic quic "$NQ"
  else RESULTS="${RESULTS:+$RESULTS,}\"quic\":null"; fi
fi
CUR=""
if [ -n "$CHANGED" ]; then
  APPLIED=true
  if [ -n "$GEN" ]; then st done "Применена стратегия $GEN: открылось $BEST_N из $NT, без Zapret — $CTRL_N"
  else st done "Подобраны способы для отдельных сервисов"; fi
else
  APPLIED=false; st done "Подходящей стратегии лучше, чем без Zapret, не нашлось"
fi
rm -f "$ZT_ROLLBACK"
mlog "подбор Zapret завершён, применено: $CHANGED"
