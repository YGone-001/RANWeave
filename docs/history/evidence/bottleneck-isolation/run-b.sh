#!/bin/bash
# the bottleneck isolation per-run driver: one TCP A-3-profile run against the ibepc
# isolated EPC, with per-hop capture, 250 ms sampling and mid-run TCP state.
# usage: run-b.sh <ul|dl> <port> <outdir> <ue-ip> [extra iperf args...]
set -u
DIRECTION=$1; PORT=$2; OUT=$3; UEIP=$4; shift 4
EXTRA="$*"
mkdir -p "$OUT"; STOP="$OUT/sampler.stop"; rm -f "$STOP"
ENBPID=$(pgrep -x lte-enb | head -1); UEPID=$(pgrep -x lte-ue | head -1)
SGWUPID=$(ip netns pids ibepc | while read p; do [ "$(cat /proc/$p/comm 2>/dev/null)" = sgwud ] && echo $p; done | head -1)
UPFPID=$(ip netns pids ibepc | while read p; do [ "$(cat /proc/$p/comm 2>/dev/null)" = upfd ] && echo $p; done | head -1)
echo "pids enb=$ENBPID ue=$UEPID sgwud=$SGWUPID upfd=$UPFPID" | tee "$OUT/pids.txt"
python3 /tmp/iapa/boundary-sampler.py --out "$OUT/sampler.jsonl" --stop "$STOP" --interval-ms 250 \
  --sock ibue:47100 --sock ibue:2152 --sock ibepc:2152 \
  --iface ibue:ibu0010 --iface ibue:ibe1 --iface ibue:lo \
  --iface ibepc:ibe0 --iface ibepc:ibtun \
  --pid "$ENBPID" --pid "$UEPID" --pid "$SGWUPID" --pid "$UPFPID" \
  --tcp-ns ibue --tcp-ns ibepc > "$OUT/sampler.err" 2>&1 &
SAMPLER=$!
ip netns exec ibue tcpdump -i ibu0010 -n -s 96 -w "$OUT/ue-tun.pcap" udp 2> "$OUT/ue-tun.err" &
T1=$!
ip netns exec ibue tcpdump -i lo -n -s 96 -w "$OUT/uu.pcap" udp port 47100 2> "$OUT/uu.err" &
T2=$!
ip netns exec ibue tcpdump -i ibe1 -n -s 96 -w "$OUT/s1u.pcap" udp port 2152 2> "$OUT/s1u.err" &
T3=$!
ip netns exec ibepc tcpdump -i ibtun -n -s 96 -w "$OUT/pdn.pcap" udp 2> "$OUT/pdn.err" &
T4=$!
sleep 1
ip netns exec ibepc iperf3 -s -B 10.98.0.1 -p "$PORT" -1 > "$OUT/iperf-server.log" 2>&1 &
SRV=$!
sleep 1
REVERSE=""; [ "$DIRECTION" = "dl" ] && REVERSE="-R"
( sleep 6; ip netns exec ibue ss -tinm > "$OUT/ss-ue.txt" 2>&1; \
  ip netns exec ibepc ss -tinm > "$OUT/ss-epc.txt" 2>&1 ) &
MID=$!
ip netns exec ibue iperf3 -c 10.98.0.1 -p "$PORT" -B "$UEIP" $REVERSE -P 4 -b 225M -t 10 -O 2 -J $EXTRA \
  > "$OUT/iperf.json" 2> "$OUT/iperf.err"
CLIENT=$?
wait $MID 2>/dev/null
sleep 1
for t in $T1 $T2 $T3 $T4; do kill -TERM "$t" 2>/dev/null; done
sleep 1
touch "$STOP"; wait $SAMPLER 2>/dev/null; wait $SRV 2>/dev/null
echo "client_exit=$CLIENT" > "$OUT/summary.txt"
grep -h "packets dropped" "$OUT"/*.err > "$OUT/tcpdump-drops.txt" 2>/dev/null || true
python3 - "$OUT" <<'EOF'
import json,sys,os
d=json.load(open(os.path.join(sys.argv[1],"iperf.json")))
e=d["end"]
print("recv_mbps", round(e["sum_received"]["bits_per_second"]/1e6,2),
      "retx", e["sum_sent"].get("retransmits"),
      "intervals", [round(i["sum"]["bits_per_second"]/1e6,1) for i in d["intervals"]])
EOF
