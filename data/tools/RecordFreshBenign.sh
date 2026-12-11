#!/bin/bash
# Fresh benign test captures (2026-12-11), recorded before any replay.
# Usage: RecordFreshBenign.sh <hexmix|longnames>   Runs in the lab client container.
set -u
MODE=$1
SERVER=10.77.0.2
RANDOM=8; [ "$MODE" = hexmix ] && RANDOM=7
OUT=/out/benign_fresh_$MODE.pcap
hexn() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
q() { dig "@$SERVER" +tries=1 +time=2 "$2" "$1" >/dev/null 2>&1; }
pause() { sleep "$(awk -v n="$1" 'BEGIN { printf "%.3f", n / 1000 }')"; }
tcpdump -i eth0 -U -w "$OUT" "udp port 53" 2>/dev/null &
DUMP=$!
sleep 2
for ((i = 0; i < 70; i++)); do
  if [ "$MODE" = hexmix ]; then
    h=$(hexn $((16 + RANDOM % 5)))              # 32 to 40 hex chars
    q "$h.img.cdn.example" A
    ((RANDOM % 2)) && q "$h.img.cdn.example" AAAA
    ((RANDOM % 3 == 0)) && q "www.example.org" A
  else
    q "the-quarterly-engineering-newsletter-archive-$((RANDOM % 900 + 100)).regional-uni-library.example.org" A
    q "student-services-portal-announcements-feed-$((RANDOM % 900 + 100)).campus-network.example.org" A
    ((RANDOM % 2)) && q "www.example.org" A
  fi
  pause $((300 + RANDOM % 2500))
done
sleep 3
kill -INT $DUMP; wait $DUMP 2>/dev/null
