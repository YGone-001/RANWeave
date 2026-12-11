#!/bin/bash
# the bottleneck isolation isolated EPC (ibepc) and UE-side namespace (ibue).
# Does not touch d10ue/d10epc, the shared EPC, or any host-wide sysctl.
set -e
ISO=/tmp/iapa/epc-b
BASE=/usr/local/src/xcloud-5gs/install
export LD_LIBRARY_PATH="$BASE/lib/x86_64-linux-gnu:$BASE/lib:$LD_LIBRARY_PATH"

ip netns list | grep -q '^ibue' && { echo "ibue already exists" >&2; exit 1; }
ip netns list | grep -q '^ibepc' && { echo "ibepc already exists" >&2; exit 1; }

ip netns add ibue
ip netns exec ibue ip link set lo up
ip link add ibh0 type veth peer name ibh1
ip link set ibh1 netns ibue
# An upstream namespace may already hold 10.99.0.1/24; only add when absent.
ip -4 addr show dev ibh0 2>/dev/null | grep -q '10.99.0.1/24' || ip addr add 10.99.0.1/24 dev ibh0
ip link set ibh0 up
ip netns exec ibue ip addr add 10.99.0.2/24 dev ibh1
ip netns exec ibue ip link set ibh1 up

ip netns add ibepc
ip netns exec ibepc ip link set lo up
ip link add ibe0 type veth peer name ibe1
ip link set ibe0 netns ibepc
ip link set ibe1 netns ibue
ip netns exec ibepc ip addr add 10.97.0.1/24 dev ibe0
ip netns exec ibepc ip addr add 10.98.0.1/32 dev ibe0
ip netns exec ibepc ip link set ibe0 up
ip netns exec ibue ip addr add 10.97.0.2/24 dev ibe1
ip netns exec ibue ip link set ibe1 up

rm -f "$ISO/mongo/mongod.lock"
ip netns exec ibepc mongod --dbpath "$ISO/mongo" --bind_ip 127.0.0.1 --port 27017 \
  --fork --logpath "$ISO/log/mongod.log" --wiredTigerCacheSizeGB 0.25 >/dev/null
sleep 1
ip netns exec ibepc mongosh --quiet "$ISO/seed.js"

for n in hss mme sgwc sgwu smf pcrf upf; do
  setsid ip netns exec ibepc "$BASE/bin/${n}d" -c "$ISO/etc/open5gs/$n.yaml" \
    > "$ISO/log/$n.console" 2>&1 &
  echo $! > "$ISO/run/$n.pid"
done

for i in $(seq 1 60); do
  if ip netns exec ibepc ip link show ibtun >/dev/null 2>&1 &&
     ip netns exec ibepc curl -s --max-time 2 http://127.0.0.2:9090/metrics | grep -q mme_session; then
    if ! ip netns exec ibepc ip -br addr show ibtun | grep -q '10.80.0.1'; then
      ip netns exec ibepc ip addr add 10.80.0.1/16 dev ibtun
      ip netns exec ibepc ip link set ibtun up
    fi
    echo "ibepc-ready"
    exit 0
  fi
  sleep 1
done
echo "ibepc-start-failed" >&2
exit 1
