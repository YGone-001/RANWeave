#!/bin/bash
# Restart the isolated eNB in ibue with a chosen config. Never touches another ns.
set -u
CFG=${1:-/tmp/iapa/epc-b/etc/open5gs/enb.yaml}
BIN=${2:-/home/agent-dev/project/RANWeave/build/lte-enb}
LOG=/tmp/iapa/epc-b/log/enb.log
pkill -TERM -x lte-enb 2>/dev/null
for _ in $(seq 1 20); do pgrep -x lte-enb >/dev/null || break; sleep 0.5; done
pgrep -x lte-enb >/dev/null && kill -9 $(pgrep -x lte-enb) 2>/dev/null
sleep 1
: > "$LOG"
setsid ip netns exec ibue "$BIN" -c "$CFG" > "$LOG" 2>&1 &
for _ in $(seq 1 45); do grep -q "S1 Setup accepted" "$LOG" && break; sleep 1; done
grep -q "S1 Setup accepted" "$LOG" || { echo "enb-start-failed"; tail -3 "$LOG"; exit 1; }
echo "enb-ready"
