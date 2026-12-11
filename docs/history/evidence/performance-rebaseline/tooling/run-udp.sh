#!/bin/bash
# Paced single-UE UDP run with per-hop capture and 250 ms boundary sampling.
# usage: run-udp.sh <pps> <echo-port> <outdir>
set -u
PPS=$1
PORT=$2
OUT=$3
R=/home/agent-dev/project/RANWeave
mkdir -p "$OUT"
STOP="$OUT/sampler.stop"; rm -f "$STOP"
ENBPID=$(pgrep -x lte-enb | head -1); UEPID=$(pgrep -x lte-ue | head -1)
SGWUPID=$(ip netns pids d10epc | while read p; do [ "$(cat /proc/$p/comm 2>/dev/null)" = sgwud ] && echo $p; done | head -1)
UPFPID=$(ip netns pids d10epc | while read p; do [ "$(cat /proc/$p/comm 2>/dev/null)" = upfd ] && echo $p; done | head -1)
echo "pids enb=$ENBPID ue=$UEPID sgwud=$SGWUPID upfd=$UPFPID" | tee "$OUT/pids.txt"
python3 /tmp/iapa/boundary-sampler.py --out "$OUT/sampler.jsonl" --stop "$STOP" --interval-ms 250 \
  --sock d10ue:47100 --sock d10ue:2152 --sock d10epc:2152 \
  --iface d10ue:d10u0010 --iface d10ue:d10e1 --iface d10ue:lo \
  --iface d10epc:d10e0 --iface d10epc:d10tun \
  --pid "$ENBPID" --pid "$UEPID" --pid "$SGWUPID" --pid "$UPFPID" \
  --tcp-ns d10ue --tcp-ns d10epc > "$OUT/sampler.err" 2>&1 &
SAMPLER=$!
ip netns exec d10ue tcpdump -i d10u0010 -n -s 96 -w "$OUT/ue-tun.pcap" udp 2> "$OUT/ue-tun.err" &
T1=$!
ip netns exec d10ue tcpdump -i lo -n -s 96 -w "$OUT/uu.pcap" udp port 47100 2> "$OUT/uu.err" &
T2=$!
ip netns exec d10ue tcpdump -i d10e1 -n -s 96 -w "$OUT/s1u.pcap" udp port 2152 2> "$OUT/s1u.err" &
T3=$!
ip netns exec d10epc tcpdump -i d10tun -n -s 96 -w "$OUT/pdn.pcap" udp 2> "$OUT/pdn.err" &
T4=$!
sleep 1
( cd "$R" && RANWEAVE_PROBE_SEQ_TRACE=1 python3 tools/lte-paced-traffic.py run --levels 1 \
  --per-ue-pps "$PPS" --duration-ms 10000 --warmup-ms 2000 --drain-ms 3000 \
  --ue-log-dir /tmp/d10-iso/log/p19i --epc-ns d10epc --ue-ns d10ue --test-ip 10.98.0.1 \
  --echo-port "$PORT" --evidence-dir "$OUT/paced" --mode lossless ) > "$OUT/paced.out" 2>&1
echo "paced_exit=$?" | tee "$OUT/summary.txt"
sleep 1
for t in $T1 $T2 $T3 $T4; do kill -TERM "$t" 2>/dev/null; done
sleep 1
touch "$STOP"; wait $SAMPLER 2>/dev/null
grep -h "packets dropped" "$OUT"/*.err > "$OUT/tcpdump-drops.txt" 2>/dev/null || true
tail -1 "$OUT/paced.out"
