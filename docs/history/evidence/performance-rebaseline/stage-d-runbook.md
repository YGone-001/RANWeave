# an earlier phase Stage D runbook — one production UE on the isolated D10 Open5GS EPC

Written 2026-11-30 from read-only research only. **Nothing below was executed.**
Legend: `[R]` read-only inspection, `[W]` mutating (creates/deletes a resource or starts a process).
Never touch the shared EPC daemons `hssd 2699631 mmed 2699681 sgwud 2699753 smfd 2699774 upfd 2699832 pcrfd 2699854`
(all `/usr/local/src/xcloud-5gs/install/bin/*`, on-disk images now `(deleted)`), host `10.10.0.139`, `ogstun`/`ogstun1`, `10.45.0.0/16`, `10.46.0.1`, or the `xcloud` MongoDB.

## 1. Components (verified present)

| Piece | Location |
|---|---|
| Start / stop isolated EPC | `/tmp/d10-iso/start-iso.sh`, `/tmp/d10-iso/stop-iso.sh` |
| Isolated Open5GS config | `/tmp/d10-iso/etc/open5gs/{hss,mme,sgwc,sgwu,smf,pcrf,upf,enb}.yaml`, `/tmp/d10-iso/etc/freeDiameter/*.conf` |
| Isolated daemon binaries | `/usr/local/src/xcloud-5gs/install/bin/{hssd,mmed,sgwcd,sgwud,smfd,pcrfd,upfd}` (all exist; `LD_LIBRARY_PATH` set in `start-iso.sh:6`) |
| Isolated Mongo dbpath | `/tmp/d10-iso/mongo` (survives; DB `xcloud_d10`) |
| Subscriber manifest | `/tmp/d10-iso/subs.json` (512 entries, keys `index,imsi,ueId,k,opc,amf,apn`, mode 600), `/tmp/d10-iso/template.json`, seeder `/tmp/d10-iso/seed.js` |
| Generated UE configs | `/tmp/d10-iso/gen/{run,r1c,detach,...}/ue<N>.yaml` (mode 600) |
| eNB config | `/tmp/d10-iso/etc/open5gs/enb.yaml` |
| Binaries under test | `/home/agent-dev/project/RANWeave/build/lte-enb`, `build/lte-ue` (Nov 30 16:08; sha256 `4fa57481…`, `6ab9ec94…`) |
| Probe | `cmake-build-release/lte-uu-traffic-probe` (`udp-echo-server udp-client tcp-echo-server tcp-client sha256-selftest`, header lines 10-14) |
| Orchestration references | `/tmp/d10-iso/master-acceptance.py`, `master-r1b-512.py` (imported as `ma`), `r1c-acceptance.py`, `r1c-level.sh`, `r1c-repro.sh` |
| Harness tools | `tools/lte-multi-ue-scale.py`, `tools/lte-paced-traffic.py`, `tools/lte-pcap-capture.py`, `tools/lte-r1c-level-capture.py`, `tools/lte-r1c-host-sampler.py`, `tools/lte-epc-socket-sampler.py`, `tools/lte-r1c-first-loss.py`, `tools/lte-r1c-tun-seqs.py` |

## 2. Address / port plan (confirmed against `start-iso.sh` + `enb.yaml`)

- host ns ↔ `d10ue`: veth `d10h0` 10.99.0.1/24 (host) ↔ `d10h1` 10.99.0.2/24 (`d10ue`). Already exists.
- `d10ue` ↔ `d10epc`: veth `d10e1` 10.97.0.2/24 (`d10ue`) ↔ `d10e0` 10.97.0.1/24 **+ 10.98.0.1/32** (`d10epc`).
- `d10epc` internals: MME S1AP `10.97.0.1:36412` (SCTP), SGW-U GTP-U `10.97.0.1:2152`, NF-internal `127.0.0.{2..7}`, metrics `127.0.0.2:9090`, mongod `127.0.0.1:27017`. All loopback binds are per-namespace, so they *look* like shared-EPC collisions and are not.
- PDN: UPF TUN `d10tun`, `10.80.0.1/16`, pool `10.80.0.0/16` (`upf.yaml:14-17`, `smf.yaml:24-29`, `mtu: 1400`). Sequential allocation observed: UE index *i* → **10.80.0.(i+1)** (leftover `d10ue` rules 10001–10008 = `from 10.80.0.2 … 10.80.0.9`).
- PDN-side test endpoint = **10.98.0.1** (a `/32` local to `d10epc`, deliberately *not* in 10.97.0.0/24 so `d10ue` cannot reach it over the veth).
- eNB in `d10ue`: `s1apIp`/`s1u.address` 10.97.0.2, `s1u.port 2152`, `allowLoopback false`, legacy `ueLink 127.0.0.1:4998`, `uu 127.0.0.1:47100`, `maxUes 512`.
- UE ports: legacy `enbLink.localPort = 30000+i`, `uu.localPort = 48000+i`, TUN `namePrefix d10u<i:03d>` (`lte-multi-ue-scale.py:519-544`).
- Ports historically used: probe/echo 5611, paced 5620, TCP 5660+, pcap 5670, recovery 5680/5681, single-UE gates 5700+, rotation 5730+. Pick fresh ones (suggested iperf3 5411 UL / 5412 DL).

## 3. Pre-flight `[R]`

```
ip netns list                         # expect only: d10ue
ip netns exec d10ue ip -br addr       # lo + d10h1 10.99.0.2/24 only (d10e1 gone with d10epc)
ip netns exec d10ue ip rule show      # STALE: 10001..10008 from 10.80.0.2..9 with EMPTY tables
ip link show type tun                 # host: ogstun, ogstun1 only; no d10tun
pgrep -x 'lte-enb|lte-ue|iperf3|tcpdump'   # none
df -h / ; free -m ; nproc             # 22 GiB free, 4.9 GiB avail, swap used 2.2 GiB, 6 vCPU
ss -lunr | grep -E '2152|36412'       # shared EPC only: 10.10.0.139:2152, 127.0.0.4/7:2152
sha256sum build/lte-enb build/lte-ue  # record fingerprint
```
Stale marker files that are harmless leftovers: `/tmp/r1c-{host,epc,final-host,final-epc,cepc,chost}.stop`,
`/tmp/d10-iso/run/*.pid` (dated Nov 30 14:14 — **do not kill by these pidfiles**; `stop-iso.sh` uses `ip netns pids d10epc`).

## 4. Start the isolated EPC `[W]`

```
PATH=$PATH bash /tmp/d10-iso/start-iso.sh            # root, host mount ns
```
Order (`start-iso.sh:8-47`): reuse/create `d10ue`+`d10h0/h1` → refuse if `d10epc` exists → `ip netns add d10epc`
→ veth `d10e0/d10e1` + addresses → `rm -f /tmp/d10-iso/mongo/mongod.lock` → `mongod --dbpath /tmp/d10-iso/mongo
--bind_ip 127.0.0.1 --port 27017 --fork` in `d10epc` → `mongosh /tmp/d10-iso/seed.js` (rewrites `xcloud_d10.subscribers`
from `subs.json`+`template.json`) → `setsid …/{hss,mme,sgwc,sgwu,smf,pcrf,upf}d -c …/{name}.yaml` (pids → `/tmp/d10-iso/run/`)
→ poll up to 60 s for `d10tun` + `curl http://127.0.0.2:9090/metrics | grep mme_session` → **manually** apply
`ip netns exec d10epc ip addr add 10.80.0.1/16 dev d10tun; ip link set d10tun up` (the licensed build opens the TUN
but does not apply the pool address) → prints `isolated-epc-ready`.

Then `[R]` verify: `ip netns exec d10epc ip -br addr` (expect d10e0 10.97.0.1 + 10.98.0.1/32, d10tun 10.80.0.1/16),
`ip netns exec d10epc curl -s http://127.0.0.2:9090/metrics | grep -E '^mme_session|^upf_'` → 0 sessions.
`[R]` subscriber count: `ip netns exec d10epc mongosh --quiet xcloud_d10 --eval 'print(db.subscribers.countDocuments({}))'` → 512.

## 5. Start the production eNB (in `d10ue`) `[W]`

```
mkdir -p /tmp/iap-research/evidence
setsid ip netns exec d10ue /home/agent-dev/project/RANWeave/build/lte-enb \
  -c /tmp/d10-iso/etc/open5gs/enb.yaml \
  > /tmp/iap-research/evidence/enb.log 2>&1 &
until grep -q "S1 Setup accepted" /tmp/iap-research/evidence/enb.log; do sleep 1; done   # ≤45 s
```
(`master-acceptance.py:96-108` uses exactly this sentinel; the state string `S1_SETUP_ESTABLISHED` is also logged, `src/lte/enb/types.cpp:26`.)
`[R]` confirm: `ip netns exec d10ue ss -un | grep 2152` and the SCTP association `ip netns exec d10ue ss -tn | grep 10.97.0.1:36412` (the eNB is the SCTP **client**, so nothing listens there).

## 6. Attach exactly ONE production UE `[W]`

Preferred (reuses the audited harness: config gen, start, readiness, TUN discovery, policy route, probe):

```
python3 /home/agent-dev/project/RANWeave/tools/lte-multi-ue-scale.py \
  --subs /tmp/d10-iso/subs.json --target 1 --start 1 --batch 1 \
  --ue /home/agent-dev/project/RANWeave/build/lte-ue \
  --probe /home/agent-dev/project/RANWeave/cmake-build-release/lte-uu-traffic-probe \
  --dir /tmp/d10-iso/gen/p19i --log /tmp/d10-iso/log/p19i \
  --ns d10ue --epc-ns d10epc --test-ip 10.98.0.1 \
  --uu-base 48000 --link-base 30000 --tun-base d10u \
  --probe-port 5611 --evidence-dir /tmp/iap-research/evidence/attach
```
It runs `setsid ip netns exec d10ue lte-ue -c gen/p19i/ue1.yaml` (`:551`), waits for
`DRB user plane configured` + `IPv4=<addr>` in the log (`:555-586`), finds the TUN by address, then
`install_policy_route("d10ue", ip, table=10001, "10.98.0.1", tun)` (`:158-172`) =
`ip rule add from <ip> lookup 10001 priority 10001` + `ip route add 10.98.0.1/32 dev <tun> table 10001`, and
probes 36/1372 B against the in-`d10epc` echo server. **`tun.namePrefix` `d10u001` must be ≤14 chars and unique.**
The UE's TUN is *created inside* `d10ue` (no `ip link set … netns` move, unlike the shared-EPC A-3 procedure).

Manual equivalent `[W]`: copy `gen/run/ue1.yaml` → start as above → read `IPv4=`/`LTE TUN` from the log →
`ip netns exec d10ue ip route get <ip>` to name the TUN → install the two policy-routing commands → `[R]`
`ip netns exec d10ue ip netns exec`-free check `ip netns exec d10ue ip -s link show <tun>`.

## 7. Prove the packet path before measuring `[R]`

```
ip netns exec d10ue ip rule show | grep 10001                 # from <ue-ip> lookup 10001
ip netns exec d10ue ip route show table 10001                 # 10.98.0.1 dev d10u001
ip netns exec d10ue ip route get 10.98.0.1 from <ue-ip>       # MUST show dev <tun>, not via 10.99.0.1
ip netns exec d10ue ip route get 10.98.0.1                    # without -B: via 10.99.0.1 (host dead end) = no shortcut
ip netns exec d10ue ping -c 3 -W 2 -I <ue-ip> 10.98.0.1       # 0% loss through radio+S1-U+UPF
```
Then a bounded PCAP (mirrors `tools/lte-r1c-level-capture.py:80-98`):
```
ip netns exec d10ue   tcpdump -i lo     -n -s 256 -w /tmp/iap-research/evidence/uu.pcap   udp port 47100 &
ip netns exec d10ue   tcpdump -i d10e1  -n -s 256 -w /tmp/iap-research/evidence/s1u-ue.pcap udp port 2152 &
ip netns exec d10epc  tcpdump -i d10e0  -n -s 256 -w /tmp/iap-research/evidence/s1u-epc.pcap udp port 2152 &
ip netns exec d10epc  tcpdump -i d10tun -n -s 256 -w /tmp/iap-research/evidence/pdn-inner.pcap ip &
ip netns exec d10ue   tcpdump -i <tun>  -n -s 256 -w /tmp/iap-research/evidence/ue-tun.pcap ip &
```
All four must be non-empty and `pdn-inner.pcap` must show `IP <ue-ip> > 10.98.0.1` (inner, un-encapsulated).
Counter cross-checks `[R]`: `ip netns exec d10ue ss -uanm`, `ip netns exec d10epc ss -uanm`,
`ip netns exec <ns> cat /proc/net/udp /proc/net/snmp /proc/net/softnet_stat`; `tools/lte-epc-socket-sampler.py --ns d10epc --out … --stop …`
and `tools/lte-r1c-host-sampler.py --ue-ns d10ue --out … --stop …` (stop = create the `--stop` file).
Per-stage UE/eNB counters appear at clean shutdown: `src/lte/ue/app.cpp:2248` (`tun-ul=/tun-dl=`),
`src/lte/enb/multiplexer.cpp:2574/2591/2600` (`radio-ul= radio-dl= s1u-ul= s1u-dl=`, Uu `frames-received=`, shared S1-U drops).
Stop tcpdump with `kill -TERM` only on the PIDs you started `[W]`.

## 8. iperf3 4 × 225 M uplink `[W]`  (historical A-3 profile)

```
ip netns exec d10epc iperf3 -s -B 10.98.0.1 -p 5411 -1 > /tmp/iap-research/evidence/iperf-ul-server.log 2>&1 &
sleep 1
ip netns exec d10ue iperf3 -c 10.98.0.1 -p 5411 -B <ue-ip> -P 4 -b 225M -t 10 -O 2 -J \
  > /tmp/iap-research/evidence/ul4.json 2> /tmp/iap-research/evidence/ul4.err
```
`[R]` sanity-check the JSON: `jq '.start | {num_streams,target_bitrate,duration,omit,reverse}'` → `4, 225000000, 10, 2, 0`.
Original command for reference (`docs/history/lte-sgwu-first-burst-attribution.md:160`, `/tmp/phase19-fhra/run_a3.sh:35,86`):
`ip netns exec p19fe iperf3 -c 10.45.0.1 -p 5301 -B 10.45.0.78 -P 4 -b 225M -t 10 -O 2 -J`.

## 9. iperf3 4 × 225 M downlink `[W]`

Restart the server ( `-1` is one-shot; `-R` needs a fresh server and a fresh port):
```
ip netns exec d10epc iperf3 -s -B 10.98.0.1 -p 5412 -1 > /tmp/iap-research/evidence/iperf-dl-server.log 2>&1 &
sleep 1
ip netns exec d10ue iperf3 -c 10.98.0.1 -p 5412 -B <ue-ip> -R -P 4 -b 225M -t 10 -O 2 -J \
  > /tmp/iap-research/evidence/dl4.json 2> /tmp/iap-research/evidence/dl4.err
```
`[R]` during the 12 s window sample `ss -tinm` on both ends for `retrans`, `rcv_space`, `rwnd_limited`, window vs BDP,
plus the UDP drop deltas above. Label as a 10 s diagnostic, never 60 s 1 Gbps acceptance.

## 10. Teardown `[W]`

```
pgrep -x iperf3 | xargs -r kill            # only your client/server PIDs
pkill -f 'build/lte-enb'                   # SIGTERM -> clean shutdown stats block
sleep 3; pkill -f 'build/lte-ue'; sleep 3; pkill -9 -f 'build/lte-ue'
for p in $(ip netns pids d10epc); do kill "$p" 2>/dev/null; done; sleep 2
for p in $(ip netns pids d10epc); do kill -9 "$p" 2>/dev/null; done
ip netns del d10epc                        # /tmp/d10-iso/stop-iso.sh does the last two steps
for pr in $(seq 10001 10512); do ip netns exec d10ue ip rule del priority $pr 2>/dev/null; done
ip netns exec d10ue ip route flush table 10001
```
`[R]` post-check: `ip netns list` (only `d10ue`), `ip link show type tun` (only ogstun/ogstun1),
`pgrep -x 'lte-enb|lte-ue|iperf3'` empty, and the shared EPC untouched: same six PIDs, `ss -lunr | grep 10.10.0.139:2152`
present, `/proc/net/sctp/eps` still shows `10.10.0.139 36412`. `d10ue`, `d10h0/d10h1` and `/tmp/d10-iso/mongo` are
intentionally retained (they pre-date this run); leave them unless a clean-from-nothing state is required.

## 11. Gotchas / risks

1. **Stale `d10ue` policy rules 10001–10008 with empty tables** (left from R1C; `clean_rules()` flushed tables but the
   `del` loop stopped early). A fresh index-1 attach gets **10.80.0.2** again. `install_policy_route` deletes and
   re-adds priority 10001, so the harness is idempotent — but a *manual* run must delete them first or risk a black hole.
   (My `ip route get 10.98.0.1 from 10.80.0.2` returned `Network is unreachable`; I could **not** distinguish
   "empty table does not fall through" from "source address not present on any link" — **inference**, clean them anyway.)
2. Do **not** bind the PDN server to `10.97.0.1` — `d10ue` reaches that over `d10e1` directly, bypassing GTP-U.
   `10.98.0.1` (or `10.80.0.1`) plus the `/32` policy route is the no-shortcut guarantee.
3. `start-iso.sh` **refuses to run if `d10epc` exists** and silently reuses an existing `d10ue`; it needs `curl`,
   `mongod`, `mongosh` in PATH (all present). `rm -f mongo/mongod.lock` handles the stale lock.
4. The eNB and UE must both live in `d10ue`: Uu is `127.0.0.1` loopback (simulated radio, not RF), and only `d10ue`
   has the `d10e1` path to the isolated MME/SGW-U.
5. `d10tun`'s `10.80.0.1/16` is applied by the script, not the daemon (`start-iso.sh:37-42`) — if you edit the script,
   keep that; without it there is no downlink route into the pool.
6. Use unique ports per test (`-1` one-shot server) and check readiness; earlier phases got zero-byte captures from a
   previous level holding the port.
7. Keep production defaults: no `s1u.receiveBufferBytes`, no sysctl, `rmem_max`/`wmem_max` stay 212,992; MTU 1400 both sides.
8. Post-R1C scheduling to remember for Stage E attribution: `EnbMultiplexer::poll` services S1-U **before** Uu with
   budgets `poll(16, 64)` (`src/lte/enb/multiplexer.cpp:360-372,403`); the UE TUN is configured `/32`
   (`src/lte/ue/tun.cpp:64`) so nothing beyond `tun.routes` is routable from the TUN by default.
9. Subscriber secrets: never print `k`/`opc`/`amf`; configs are mode 600 under `/tmp/d10-iso/gen`, never in Git;
   `seed.js` writes only to `xcloud_d10` in the isolated mongod.
