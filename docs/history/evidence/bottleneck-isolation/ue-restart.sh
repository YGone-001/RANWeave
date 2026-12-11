#!/bin/bash
# Restart the single test UE in ibue with a chosen binary and optional YAML.
# Prints the UE IPv4 on success. Never touches another namespace.
set -u
BIN=$1
CFG=${2:-/tmp/iapa/epc-b/gen/ue1.yaml}
LOG=${3:-/tmp/iapa/epc-b/log/ue-run.log}
TRACE=${4:-1}
pkill -TERM -x lte-ue 2>/dev/null
for _ in $(seq 1 20); do pgrep -x lte-ue >/dev/null || break; sleep 0.5; done
pgrep -x lte-ue >/dev/null && kill -9 $(pgrep -x lte-ue) 2>/dev/null
# The eNB releases a silent peer after 10 s; a fresh attach needs that stale
# access gone first, otherwise the MME's ECM-IDLE session collides with it.
sleep 12
: > "$LOG"
if [ "$TRACE" = "1" ]; then
  setsid ip netns exec ibue env RANWEAVE_DRB_TRACE=1 "$BIN" -c "$CFG" > "$LOG" 2>&1 &
else
  setsid ip netns exec ibue "$BIN" -c "$CFG" > "$LOG" 2>&1 &
fi
for _ in $(seq 1 60); do grep -q "DRB user plane configured" "$LOG" && break; sleep 1; done
LINE=$(grep -aE "LTE TUN [^ ]+ configured with" "$LOG" | tail -1)
IP=$(printf '%s' "$LINE" | sed -n 's/.*configured with \([0-9.]*\)\/32.*/\1/p')
TUN=$(printf '%s' "$LINE" | sed -n 's/.*LTE TUN \([^ ]*\) configured.*/\1/p')
if [ -z "$IP" ] || [ -z "$TUN" ]; then echo "restart-failed"; tail -3 "$LOG"; exit 1; fi
ip netns exec ibue ip rule del priority 10001 2>/dev/null
ip netns exec ibue ip rule add from "$IP" lookup 10001 priority 10001
ip netns exec ibue ip route replace 10.98.0.1/32 dev "$TUN" table 10001
ip netns exec ibue ip route get 10.98.0.1 from "$IP" | grep -q "dev $TUN" || { echo "route-failed"; exit 1; }
echo "$IP"
