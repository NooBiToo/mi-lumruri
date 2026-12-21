#!/usr/bin/env bash
# Integration test for the service-specific passes, isolated from router, WAN and NFQUEUE.
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
export MITT_ROOT="$d" MITT_QUIET=1 MITT_ZT_SETTLE=0 MITT_ZT_APPLY_WAIT=0
run="$d/tmp/mi-lumruri"
bin="$run/bin"
etc="$d/data/mi-lumruri/etc"
mkdir -p "$bin" "$etc" "$run/render" "$run/scripts"
cp package/scripts/mitt-{lib,zapret-test}.sh "$run/scripts/"
touch "$run/render/nfqws2.args"
export PATH="$bin:$PATH" MITT_ZAPRET_TARGETS="$d/targets"
export ZLAB="$d"
printf 'general auto\nyoutube auto\ndiscord auto\nvideo auto\nquic auto\n' >"$etc/config.json"
printf 'discord\nyoutube\n' >"$run/render/zapret-watch"
cat >"$d/targets" <<'EOF'
required https://discord.com/api/v10/gateway
required https://gateway.discord.gg/
required https://www.youtube.com/
required https://youtubei.googleapis.com/generate_204
required https://i.ytimg.com/vi/test/hqdefault.jpg
required media
required quic:www.youtube.com
EOF
cat >"$bin/mi-tt-ctl" <<'EOF'
#!/bin/sh
case "$1" in
 zapret-list) case "$2" in discord) echo d1 d15;; youtube) echo yv42;; video) echo gv2;; quic) echo q5;; esac;;
 zapret-set) sed -i "s/^$3 .*/$3 $4/" "$2";;
 zapret-get) cat "$2";;
 zapret-active) echo active;;
 zapret-video) echo https://cdn.googlevideo.com/videoplayback?test;;
 zapret-args) echo "$2";;
 *) exit 2;;
esac
EOF
cat >"$bin/nfqws2" <<'EOF'
#!/bin/sh
echo "$1" >"$ZLAB/current"
trap 'rm -f "$ZLAB/current"; exit' TERM
while :; do /bin/sleep 0.01; done
EOF
cat >"$bin/curl" <<'EOF'
#!/bin/sh
for url; do :; done
case "$url" in *discord*) want=d15;; *googlevideo*) want=gv2;; *) want=yv42;; esac
cur=$(cat "$ZLAB/current" 2>/dev/null)
if [ "$cur" = active ] && [ -f "$ZLAB/monitor" ]; then
  [ "$want" != d15 ] || [ -f "$ZLAB/restored" ] || exit 28
else
  [ "$cur" = "$want" ] || exit 28
fi
case "$url" in *generate_204) echo '204 0';; *videoplayback*) echo '206 65536 video/mp4';; *) echo '200 100';; esac
EOF
cat >"$bin/quic-probe" <<'EOF'
#!/bin/sh
echo "$1 $MITT_PROBE_FAMILY" >>"$ZLAB/probe-families"
cur=$(cat "$ZLAB/current" 2>/dev/null)
case "$1" in
 discord-api|discord-gateway)
   if [ -f "$ZLAB/latency" ]; then
     case "$cur" in
       active) echo 4900;;
       d1) echo 980;;
       d15)
         if [ "$1" = discord-api ]; then echo 100
         elif [ -f "$ZLAB/regress" ] && [ -f "$ZLAB/tried" ]; then echo 4800
         else touch "$ZLAB/tried"; echo 300; fi;;
       *) exit 1;;
     esac
   elif [ "$cur" = d15 ]; then echo 330
   elif [ "$cur" = active ] && [ -f "$ZLAB/monitor" ] && [ -f "$ZLAB/restored" ]; then echo 360
   else exit 1; fi;;
 *) [ "$cur" = q5 ];;
esac
EOF
printf '#!/bin/sh\n/bin/sleep 0.05\n' >"$bin/usleep"
cp "$bin/usleep" "$bin/sleep"
chmod +x "$bin"/*
touch "$run/zapret-video.url"
test_script() { sh "$run/scripts/mitt-zapret-test.sh" "$@"; }
test_script quick
python3 - "$run/run/zapret-test.json" <<'PY'
import json,sys
s=json.load(open(sys.argv[1]))
assert s['state']=='done' and s['applied'] and not s['general'],s
for key,expected in [('discord','d15'),('youtube','yv42'),('video','gv2'),('quic','q5')]:
    assert s[key]['id']==expected and s['checks'][key]['opened']==s['checks'][key]['total'],s
PY
# Имитация двух прямых маршрутов и ответа DNS по обоим семействам.
printf '{"v6_rules":[{}]}\n' >"$run/render/policy.json"
printf '#!/bin/sh\necho default\n' >"$bin/ip"
printf '#!/bin/sh\necho "Name: test"\necho "Address 1: 192.0.2.1"\necho "Address 2: 2001:db8::1"\n' >"$bin/nslookup"
chmod +x "$bin/ip" "$bin/nslookup"
: >"$ZLAB/probe-families"
test_script quick
for family in 4 6; do
  grep -qx "discord-api $family" "$ZLAB/probe-families"
  grep -qx "discord-gateway $family" "$ZLAB/probe-families"
  grep -qx "www.youtube.com $family" "$ZLAB/probe-families"
done
rm "$run/render/policy.json"
echo 'PASS: IPv4 and IPv6 probes for Discord and QUIC'
cp "$run/run/zapret-test.json" "$d/manual"
touch "$d/monitor"
test_script watch
test ! -s "$run/zapret-vpn"
test_script watch
test "$(cat "$run/zapret-vpn")" = discord
touch "$d/restored"
test_script watch
test "$(cat "$run/zapret-vpn")" = discord
test_script watch
test ! -s "$run/zapret-vpn"
cmp "$d/manual" "$run/run/zapret-test.json"
echo 'PASS: Discord, YouTube, video, QUIC, fallback and recovery'

grep discord "$d/targets" >"$d/discord"
export MITT_ZAPRET_TARGETS="$d/discord"
sed -i 's/^discord .*/discord auto/' "$etc/config.json"
touch "$d/latency" "$d/regress"
test_script quick
grep -qx 'discord auto' "$etc/config.json"
grep -q '"discordReadyMs":4900' "$run/run/zapret-test.json"
rm "$d/regress"
test_script quick
grep -qx 'discord d15' "$etc/config.json"
grep -q '"discordReadyMs":300' "$run/run/zapret-test.json"
echo 'PASS: Discord chooses the fastest complete pair and rejects transient speedups'
