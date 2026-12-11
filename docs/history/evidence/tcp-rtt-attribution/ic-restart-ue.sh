#!/bin/bash
set -u
BIN=${1:-/home/agent-dev/project/RANWeave/build/lte-ue}
LOG=/tmp/iapa/epc-c/log/ue-run.log
pkill -TERM -x lte-ue 2>/dev/null
for _ in $(seq 1 20); do pgrep -x lte-ue >/dev/null || break; sleep 0.5; done
pgrep -x lte-ue >/dev/null && kill -9 $(pgrep -x lte-ue) 2>/dev/null
rm -f /tmp/iapa/epc-c/trace/ue-ue*-ebi5.jsonl
sleep 2
: > "$LOG"
setsid ip netns exec icue env RANWEAVE_DRB_TRACE=1 RANWEAVE_RLC_TRACE_MODE=anomaly RANWEAVE_RLC_TRACE_DIR=/tmp/iapa/epc-c/trace \
  RANWEAVE_RLC_TRACE_UES=all RANWEAVE_RLC_TRACE_EBIS=5 RANWEAVE_RLC_TRACE_MAX=2000000 RANWEAVE_RLC_TRACE_RING=4096 \
  "$BIN" -c /tmp/iapa/epc-c/gen/ue1.yaml > "$LOG" 2>&1 &
for _ in $(seq 1 60); do grep -q "DRB user plane configured" "$LOG" && break; sleep 1; done
LINE=$(grep -aE "LTE TUN [^ ]+ configured with" "$LOG" | tail -1)
IP=$(printf '%s' "$LINE" | sed -n 's/.*configured with \([0-9.]*\)\/32.*/\1/p')
TUN=$(printf '%s' "$LINE" | sed -n 's/.*LTE TUN \([^ ]*\) configured.*/\1/p')
[ -n "$IP" ] && [ -n "$TUN" ] || { echo ue-failed; tail -3 "$LOG"; exit 1; }
ip netns exec icue ip rule del priority 10001 2>/dev/null
ip netns exec icue ip rule add from "$IP" lookup 10001 priority 10001
ip netns exec icue ip route replace 10.98.0.1/32 dev "$TUN" table 10001
ip netns exec icue ip route get 10.98.0.1 from "$IP" | grep -q "dev $TUN" || { echo route-failed; exit 1; }
echo "$IP"
