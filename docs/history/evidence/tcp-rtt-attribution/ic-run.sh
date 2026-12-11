#!/bin/bash
# the TCP RTT attribution per-run driver: TCP profile over the icepc isolated EPC with
# five boundary captures, 250 ms TCP state at both ends, and clock alignment.
# usage: ic-run.sh <ul|dl> <streams> <rate> <port> <outdir> <ue-ip>
set -u
DIR=$1; STREAMS=$2; RATE=$3; PORT=$4; OUT=$5; UEIP=$6
mkdir -p "$OUT"; rm -f "$OUT/stop"
ENBPID=$(pgrep -x lte-enb | head -1); UEPID=$(pgrep -x lte-ue | head -1)
SGWUPID=$(ip netns pids icepc | while read p; do [ "$(cat /proc/$p/comm 2>/dev/null)" = sgwud ] && echo $p; done | head -1)
UPFPID=$(ip netns pids icepc | while read p; do [ "$(cat /proc/$p/comm 2>/dev/null)" = upfd ] && echo $p; done | head -1)
echo "pids enb=$ENBPID ue=$UEPID sgwud=$SGWUPID upfd=$UPFPID" > "$OUT/pids.txt"
python3 -c 'import time; r=time.time_ns(); m=time.monotonic_ns(); print(f"realtime_ns={r} monotonic_ns={m} offset_ns={r-m}")' > "$OUT/clock-before.txt"
python3 /tmp/iapa/boundary-sampler.py --out "$OUT/sampler.jsonl" --stop "$OUT/stop" --interval-ms 250 \
  --sock icue:47100 --sock icue:2152 --sock icepc:2152 \
  --iface icue:icu0010 --iface icue:ice1 --iface icue:lo \
  --iface icepc:ice0 --iface icepc:ictun \
  --pid "$ENBPID" --pid "$UEPID" --pid "$SGWUPID" --pid "$UPFPID" \
  --tcp-ns icue --tcp-ns icepc > "$OUT/sampler.err" 2>&1 &
SAMPLER=$!
# 250 ms TCP state at both endpoints, timestamped, one file per end.
if [ "${SS:-1}" = "1" ]; then ( while [ ! -f "$OUT/stop" ]; do
    printf 'ts=%.6f\n' "$(date +%s.%N)"; ip netns exec icue ss -tinm 2>/dev/null | grep -A1 ESTAB
    sleep 0.25; done ) > "$OUT/tcpstate-ue.txt" 2>&1 & fi
SSUE=$!
if [ "${SS:-1}" = "1" ]; then ( while [ ! -f "$OUT/stop" ]; do
    printf 'ts=%.6f\n' "$(date +%s.%N)"; ip netns exec icepc ss -tinm 2>/dev/null | grep -A1 ESTAB
    sleep 0.25; done ) > "$OUT/tcpstate-epc.txt" 2>&1 & fi
SSEPC=$!
ip netns exec icue tcpdump -i icu0010 -n -s 128 -w "$OUT/ue-tun.pcap" tcp 2> "$OUT/ue-tun.err" &
T1=$!
ip netns exec icue tcpdump -i lo -n -s 128 -w "$OUT/uu.pcap" udp port 47100 2> "$OUT/uu.err" &
T2=$!
ip netns exec icue tcpdump -i ice1 -n -s 128 -w "$OUT/s1u.pcap" udp port 2152 2> "$OUT/s1u.err" &
T3=$!
ip netns exec icepc tcpdump -i ictun -n -s 128 -w "$OUT/pdn.pcap" tcp 2> "$OUT/pdn.err" &
T4=$!
if [ "${INT:-1}" = "1" ]; then ip netns exec icepc tcpdump -i lo -n -s 128 -w "$OUT/gtpu-internal.pcap" udp port 2152 2> "$OUT/gtpu-internal.err" &
T5=$!; else T5=""; fi
sleep 1
ip netns exec icepc iperf3 -s -B 10.98.0.1 -p "$PORT" -1 > "$OUT/iperf-server.log" 2>&1 &
SRV=$!
sleep 1
REV=""; [ "$DIR" = "dl" ] && REV="-R"
ip netns exec icue iperf3 -c 10.98.0.1 -p "$PORT" -B "$UEIP" $REV -P "$STREAMS" -b "$RATE" -t 10 -O 2 -J \
  > "$OUT/iperf.json" 2> "$OUT/iperf.err"
CLIENT=$?
sleep 1
for t in $T1 $T2 $T3 $T4 $T5; do kill -TERM "$t" 2>/dev/null; done
sleep 1; touch "$OUT/stop"; wait $SAMPLER 2>/dev/null; wait $SRV 2>/dev/null
python3 -c 'import time; r=time.time_ns(); m=time.monotonic_ns(); print(f"realtime_ns={r} monotonic_ns={m} offset_ns={r-m}")' > "$OUT/clock-after.txt"
echo "client_exit=$CLIENT" > "$OUT/summary.txt"
grep -h "packets dropped" "$OUT"/*.err > "$OUT/tcpdump-drops.txt" 2>/dev/null || true
python3 - "$OUT" <<'EOF'
import json,sys,os
d=json.load(open(os.path.join(sys.argv[1],"iperf.json"))); e=d["end"]
print("recv_mbps", round(e["sum_received"]["bits_per_second"]/1e6,2), "retx", e["sum_sent"].get("retransmits"),
      "intervals", [round(i["sum"]["bits_per_second"]/1e6,1) for i in d["intervals"]])
EOF
