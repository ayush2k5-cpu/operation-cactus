#!/bin/bash
# Benign DNS with long hex content-hash names (32 and 40 chars) mixed with ordinary names.
set -u
SERVER=10.77.0.2
RANDOM=42
OUT=/out/benign_hard_hexnames.pcap
hexn() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
q() { dig "@$SERVER" +tries=1 +time=2 "$1" A >/dev/null 2>&1; }
tcpdump -i eth0 -U -w "$OUT" "udp port 53" 2>/dev/null &
DUMP=$!
sleep 2
for ((i = 0; i < 60; i++)); do
  q "$(hexn 16).blobs.assets.example"
  sleep 0.6
  q "$(hexn 20).cache.assets.example"
  sleep 0.6
  q "www.example.org"
  sleep "$(awk -v n=$((400 + RANDOM % 1800)) 'BEGIN{printf "%.3f", n/1000}')"
done
sleep 3
kill -INT $DUMP; wait $DUMP 2>/dev/null
