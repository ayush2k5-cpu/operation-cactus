#!/bin/bash
# Second set of fresh benign test captures (2026-12-11). Usage: RecordFresh2Benign.sh <chains|slugs>
set -u
MODE=$1
SERVER=10.77.0.2
RANDOM=21; [ "$MODE" = slugs ] && RANDOM=22
OUT=/out/benign_fresh2_$MODE.pcap
q() { dig "@$SERVER" +tries=1 +time=2 "$1" A >/dev/null 2>&1; }
pause() { sleep "$(awk -v n="$1" 'BEGIN { printf "%.3f", n / 1000 }')"; }
tcpdump -i eth0 -U -w "$OUT" "udp port 53" 2>/dev/null &
DUMP=$!
sleep 2
for ((i = 0; i < 70; i++)); do
  if [ "$MODE" = chains ]; then
    q "lab$((RANDOM % 90 + 10)).engineering.north-campus.infrastructure.university-network.example.org"
    q "mail-gateway$((RANDOM % 9 + 1)).smtp.regional-datacenter.operations.university-network.example.org"
  else
    q "assets-prod-eu-west-1-static-content-bucket-$((RANDOM % 9000 + 1000))-$((RANDOM % 90 + 10))x.example.org"
    q "release-notes-2026-december-update-$((RANDOM % 90 + 10))-changelog-preview-build-$((RANDOM % 900 + 100)).example.org"
  fi
  ((RANDOM % 2)) && q "www.example.org"
  pause $((300 + RANDOM % 2500))
done
sleep 3
kill -INT $DUMP; wait $DUMP 2>/dev/null
