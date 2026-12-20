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
 zapret-list) case "$2" in discord) echo d1;; youtube) echo yv42;; video) echo gv2;; quic) echo q5;; esac;;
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
case "$url" in *discord*) want=d1;; *googlevideo*) want=gv2;; *) want=yv42;; esac
cur=$(cat "$ZLAB/current" 2>/dev/null)
if [ "$cur" = active ] && [ -f "$ZLAB/monitor" ]; then
  [ "$want" != d1 ] || [ -f "$ZLAB/restored" ] || exit 28
else
  [ "$cur" = "$want" ] || exit 28
fi
case "$url" in *generate_204) echo '204 0';; *videoplayback*) echo '206 65536 video/mp4';; *) echo '200 100';; esac
EOF
cat >"$bin/quic-probe" <<'EOF'
#!/bin/sh
[ "$(cat "$ZLAB/current" 2>/dev/null)" = q5 ]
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
for key,expected in [('discord','d1'),('youtube','yv42'),('video','gv2'),('quic','q5')]:
    assert s[key]['id']==expected and s['checks'][key]['opened']==s['checks'][key]['total'],s
PY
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
