#!/bin/bash
set -u
CFG=/tmp/iapa/epc-c/etc/open5gs/enb.yaml
LOG=/tmp/iapa/epc-c/log/enb.log
pkill -TERM -x lte-enb 2>/dev/null
for _ in $(seq 1 20); do pgrep -x lte-enb >/dev/null || break; sleep 0.5; done
pgrep -x lte-enb >/dev/null && kill -9 $(pgrep -x lte-enb) 2>/dev/null
rm -f /tmp/iapa/epc-c/trace/enb-ue*-ebi5.jsonl
: > "$LOG"
setsid ip netns exec icue env RANWEAVE_RLC_TRACE_MODE=anomaly RANWEAVE_RLC_TRACE_DIR=/tmp/iapa/epc-c/trace RANWEAVE_RLC_TRACE_UES=all \
  RANWEAVE_RLC_TRACE_EBIS=5 RANWEAVE_RLC_TRACE_MAX=2000000 RANWEAVE_RLC_TRACE_RING=4096 \
  /home/agent-dev/project/RANWeave/build/lte-enb -c "$CFG" > "$LOG" 2>&1 &
for _ in $(seq 1 45); do grep -q "S1 Setup accepted" "$LOG" && break; sleep 1; done
grep -q "S1 Setup accepted" "$LOG" || { echo enb-failed; exit 1; }
echo enb-ready
