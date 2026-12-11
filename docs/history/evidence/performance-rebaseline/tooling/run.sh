#!/bin/bash
# the performance rebaseline Stage D driver: one bounded A-3-profile run (4 x 225 Mbit/s,
# -t 10 -O 2) against the isolated EPC, with per-hop capture and 250 ms sampling.
# usage: run.sh <ul|dl> <port> <outdir> <ue-ip>
set -u
DIRECTION=$1
PORT=$2
OUT=$3
UEIP=$4
R=/home/agent-dev/project/RANWeave
mkdir -p "$OUT"
STOP="$OUT/sampler.stop"
rm -f "$STOP"
ENBPID=$(pgrep -x lte-enb | head -1)
UEPID=$(pgrep -x lte-ue | head -1)
SGWUPID=$(ip netns pids d10epc | while read p; do [ "$(cat /proc/$p/comm 2>/dev/null)" = sgwud ] && echo $p; done | head -1)
UPFPID=$(ip netns pids d10epc | while read p; do [ "$(cat /proc/$p/comm 2>/dev/null)" = upfd ] && echo $p; done | head -1)
echo "pids enb=$ENBPID ue=$UEPID sgwud=$SGWUPID upfd=$UPFPID" | tee "$OUT/pids.txt"

python3 /tmp/iapa/boundary-sampler.py --out "$OUT/sampler.jsonl" --stop "$STOP" --interval-ms 250 \
  --sock d10ue:47100 --sock d10ue:2152 --sock d10epc:2152 --sock d10epc:47100 \
  --iface d10ue:d10u0010 --iface d10ue:d10e1 --iface d10ue:lo \
  --iface d10epc:d10e0 --iface d10epc:d10tun \
  --pid "$ENBPID" --pid "$UEPID" --pid "$SGWUPID" --pid "$UPFPID" \
  --tcp-ns host --tcp-ns d10ue --tcp-ns d10epc > "$OUT/sampler.err" 2>&1 &
SAMPLER=$!

ip netns exec d10ue tcpdump -i d10u0010 -n -s 96 -w "$OUT/ue-tun.pcap" ip 2> "$OUT/ue-tun.tcpdump.err" &
T1=$!
ip netns exec d10ue tcpdump -i lo -n -s 96 -w "$OUT/uu.pcap" udp port 47100 2> "$OUT/uu.tcpdump.err" &
T2=$!
ip netns exec d10ue tcpdump -i d10e1 -n -s 96 -w "$OUT/s1u-sent.pcap" udp port 2152 2> "$OUT/s1u-sent.tcpdump.err" &
T3=$!
ip netns exec d10epc tcpdump -i d10e0 -n -s 96 -w "$OUT/s1u-recv.pcap" udp port 2152 2> "$OUT/s1u-recv.tcpdump.err" &
T4=$!
ip netns exec d10epc tcpdump -i d10tun -n -s 96 -w "$OUT/pdn.pcap" ip 2> "$OUT/pdn.tcpdump.err" &
T5=$!
sleep 1

ip netns exec d10epc iperf3 -s -B 10.98.0.1 -p "$PORT" -1 > "$OUT/iperf-server.log" 2>&1 &
SRV=$!
sleep 1
REVERSE=""
[ "$DIRECTION" = "dl" ] && REVERSE="-R"
date -u +%FT%T.%NZ > "$OUT/start.stamp"
( sleep 6; ip netns exec d10ue ss -tinm > "$OUT/ss-ue.txt" 2>&1; \
  ip netns exec d10epc ss -tinm > "$OUT/ss-epc.txt" 2>&1; \
  date -u +%FT%T.%NZ > "$OUT/mid.stamp" ) &
MID=$!
ip netns exec d10ue iperf3 -c 10.98.0.1 -p "$PORT" -B "$UEIP" $REVERSE -P 4 -b 225M -t 10 -O 2 -J \
  > "$OUT/iperf.json" 2> "$OUT/iperf.err"
CLIENT=$?
date -u +%FT%T.%NZ > "$OUT/end.stamp"
wait $MID 2>/dev/null
sleep 1
for t in $T1 $T2 $T3 $T4 $T5; do kill -TERM "$t" 2>/dev/null; done
sleep 1
touch "$STOP"
wait $SAMPLER 2>/dev/null
wait $SRV 2>/dev/null
echo "client_exit=$CLIENT" | tee "$OUT/summary.txt"
cat "$OUT"/*.tcpdump.err >> "$OUT/tcpdump-drops.txt" 2>/dev/null
grep -h "packets dropped" "$OUT"/*.tcpdump.err > "$OUT/tcpdump-drops.txt" 2>/dev/null || echo "no-kernel-drops-reported" >> "$OUT/tcpdump-drops.txt"
echo "done $OUT"
